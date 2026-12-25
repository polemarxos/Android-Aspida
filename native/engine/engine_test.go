package engine

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ---- unit tests ----

func TestBlocklistFormats(t *testing.T) {
	b := NewBlocklist()
	b.AddReader(strings.NewReader(`# comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.org other.example.org # trailing
0.0.0.0 localhost
||adserver.net^
||withopts.net^$third-party
||popups.net^$popup,third-party
||imagesonly.net^$image
||path.net^/ads/
||facebook.com^$third-party
||tracker.facebook.com^$third-party
@@||good.adserver.net^
@@||cosmetic.adserver.net^$generichide
example.org##.banner
###ad
plain.example.net
/regex/
`))
	cases := map[string]bool{
		"ads.example.com":       true,
		"sub.ads.example.com":   false, // hosts entries are exact
		"tracker.example.org":   true,
		"other.example.org":     true,
		"localhost":             false,
		"adserver.net":          true,
		"x.y.adserver.net":      true,
		"good.adserver.net":     false,
		"a.good.adserver.net":   false,
		"withopts.net":          true,
		"popups.net":            true,
		"imagesonly.net":        false,
		"path.net":              false,
		"facebook.com":          false, // only blocked when embedded: never by name
		"tracker.facebook.com":  true,
		"cosmetic.adserver.net": true, // "don't hide page parts" is not an allow
		"example.org":           false,
		"plain.example.net":     true,
		"example.com":           false,
		"ADS.Example.COM.":      true,
	}
	for name, want := range cases {
		if got := b.Blocked(name); got != want {
			t.Errorf("Blocked(%q) = %v, want %v", name, got, want)
		}
	}
	b.BlockDomain("mine.com")
	b.AllowDomain("ok.mine.com")
	if !b.Blocked("x.mine.com") || b.Blocked("ok.mine.com") {
		t.Error("user entries")
	}
}

func dnsQueryMsg(id uint16, name string, qtype uint16) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m[0:2], id)
	m[2] = 0x01 // RD
	binary.BigEndian.PutUint16(m[4:6], 1)
	for _, l := range strings.Split(name, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return m
}

func TestDNS(t *testing.T) {
	q := dnsQueryMsg(0x1234, "Ads.Example.com", dnsTypeA)
	dq, err := parseDNSQuery(q)
	if err != nil || dq.name != "ads.example.com" || dq.qtype != dnsTypeA || dq.id != 0x1234 {
		t.Fatalf("parse: %+v %v", dq, err)
	}
	r := blockedDNSResponse(q, dq)
	name, addrs := dnsAnswers(r)
	if name != "ads.example.com" || len(addrs) != 1 || !addrs[0].IsUnspecified() || !addrs[0].Is4() {
		t.Fatalf("blocked A answer: %q %v", name, addrs)
	}
	q6 := dnsQueryMsg(1, "x.com", dnsTypeAAAA)
	dq6, _ := parseDNSQuery(q6)
	_, addrs = dnsAnswers(blockedDNSResponse(q6, dq6))
	if len(addrs) != 1 || !addrs[0].Is6() {
		t.Fatalf("blocked AAAA: %v", addrs)
	}
	qmx := dnsQueryMsg(1, "x.com", 15)
	dqmx, _ := parseDNSQuery(qmx)
	if rc := blockedDNSResponse(qmx, dqmx)[3] & 0x0f; rc != 3 {
		t.Fatalf("MX rcode %d", rc)
	}
}

func TestSNI(t *testing.T) {
	// Capture a real ClientHello from crypto/tls.
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: "Ads.Example.COM", InsecureSkipVerify: true})
		c.Handshake()
	}()
	buf := make([]byte, 16384)
	n, _ := b.Read(buf)
	a.Close()
	b.Close()
	if got := parseSNI(buf[:n]); got != "ads.example.com" {
		t.Fatalf("SNI = %q", got)
	}
	if parseSNI([]byte("GET / HTTP/1.1\r\n")) != "" {
		t.Fatal("not TLS")
	}
}

func TestChecksums(t *testing.T) {
	src := netip.MustParseAddrPort("10.0.0.2:5000")
	dst := netip.MustParseAddrPort("10.0.0.1:53")
	pkt := buildUDP(src, dst, []byte("hello"))
	p, ok := parsePacket(pkt)
	if !ok || p.sport != 5000 || p.dport != 53 || string(p.payload) != "hello" {
		t.Fatal("parse")
	}
	if checksumFold(checksumAdd(0, pkt[:20])) != 0 {
		t.Fatal("ip checksum")
	}
	if checksumFold(checksumAdd(pseudoSum(p.src, p.dst, protoUDP, len(pkt)-20), pkt[20:])) != 0 {
		t.Fatal("udp checksum")
	}
	// "Port unreachable" answers carry a valid checksum and go back to the sender.
	for _, pair := range [][2]string{{"10.0.0.2:5000", "10.0.0.1:443"}, {"[fd00::2]:5000", "[2606:4700::1]:443"}} {
		q, _ := parsePacket(buildUDP(netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1]), []byte("quic")))
		r, ok := parsePacket(buildUnreachable(&q))
		if !ok || r.dst != q.src || r.src != q.dst {
			t.Fatalf("unreachable for %v", pair)
		}
		icmp := r.raw[r.ipHdrLen:]
		var sum uint32
		if r.ver == 6 {
			sum = pseudoSum(r.src, r.dst, protoICMPv6, len(icmp))
		}
		if checksumFold(checksumAdd(sum, icmp)) != 0 {
			t.Fatalf("bad ICMP checksum for %v", pair)
		}
	}

	src6 := netip.MustParseAddrPort("[fd00::2]:5000")
	dst6 := netip.MustParseAddrPort("[fd00::1]:80")
	p6, ok := parsePacket(buildUDP(src6, dst6, []byte("x")))
	if !ok || p6.ver != 6 || p6.dst != dst6.Addr() {
		t.Fatal("v6")
	}
}

func clientHello(t *testing.T, name string) []byte {
	a, b := net.Pipe()
	go func() {
		// Many ALPN names make the hello bigger than one packet, like a modern browser's.
		protos := []string{}
		for i := 0; i < 60; i++ {
			protos = append(protos, fmt.Sprintf("proto-%02d-%s", i, strings.Repeat("x", 20)))
		}
		c := tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: protos})
		c.Handshake()
	}()
	buf := make([]byte, 65536)
	n, _ := io.ReadAtLeast(b, buf, 5)
	need := 5 + int(binary.BigEndian.Uint16(buf[3:5]))
	for n < need {
		m, err := b.Read(buf[n:])
		if err != nil {
			break
		}
		n += m
	}
	a.Close()
	b.Close()
	return buf[:n]
}

func TestSNIOverSegments(t *testing.T) {
	hello := clientHello(t, "ads.example.com")
	if len(hello) < 1500 {
		t.Fatalf("hello only %d bytes", len(hello))
	}
	// In three segments, with a retransmission of the first.
	f := &flow{}
	segs := []struct {
		off, end int
	}{{0, 40}, {0, 40}, {40, 1000}, {1000, len(hello)}}
	var sni string
	var done bool
	for _, s := range segs {
		p := &packet{seq: 1000 + uint32(s.off), payload: hello[s.off:s.end]}
		sni, done = f.feedHello(p)
		if done {
			break
		}
	}
	if !done || sni != "ads.example.com" {
		t.Fatalf("sni %q done %v", sni, done)
	}
	// Not TLS: done at once.
	if _, done := (&flow{}).feedHello(&packet{payload: []byte("GET / HTTP/1.1")}); !done {
		t.Fatal("plain HTTP not done")
	}
}

func TestSafeHost(t *testing.T) {
	if safeHost("Ads.example.com") != "Ads.example.com" || safeHost("a\x00b\xf0\x9f\x98\x80.com") != "a?b????.com" {
		t.Fatal(safeHost("a\x00b\xf0\x9f\x98\x80.com"))
	}
}

func TestLogSwitch(t *testing.T) {
	resetState(10123)
	ClearLog()
	before := Events(0)
	SetOptions(`{"adblock":true,"log":false}`)
	Log.add(Event{UID: 10123, Kind: "dns", Host: "ads.example.com", Act: ActAd})
	if Events(0) != before {
		t.Fatal("log off but a line was recorded")
	}
	if !strings.Contains(Stats(), `"dnsBlocked":1`) {
		t.Fatalf("counters must still count: %s", Stats())
	}
	SetOptions(`{"adblock":true,"log":true}`)
	Log.add(Event{UID: 10123, Kind: "dns", Host: "ads.example.com", Act: ActAd})
	if !strings.Contains(Events(0), "ads.example.com") {
		t.Fatal("log on but nothing recorded")
	}
}

func TestStatsSurvive(t *testing.T) {
	resetState(10123)
	ResetStats()
	Log.add(Event{UID: 10123, Kind: "dns", Host: "ads.example.com", Act: ActAd})
	Log.bytes(10123, 100, 900)
	saved := Stats()
	// Clearing the log keeps the counters.
	ClearLog()
	if Stats() != saved {
		t.Fatal("clearing the log changed the counters")
	}
	// After a restart the saved counters come back and keep counting.
	ResetStats()
	if strings.Contains(Stats(), `"dnsBlocked":1`) {
		t.Fatal("reset did not reset")
	}
	if err := RestoreStats(saved); err != nil {
		t.Fatal(err)
	}
	Log.add(Event{UID: 10123, Kind: "dns", Host: "ads2.example.com", Act: ActAd})
	st := Stats()
	for _, want := range []string{`"dnsBlocked":2`, `"down":900`, `"10123":{`} {
		if !strings.Contains(st, want) {
			t.Fatalf("missing %s in %s", want, st)
		}
	}
	if RestoreStats("not json") == nil {
		t.Fatal("bad file accepted")
	}
}

func TestOtherUserRules(t *testing.T) {
	resetState(10123)
	SetRules(`{"10123":{"w":true,"m":true}}`)
	if !fwBlocked(10123) || !fwBlocked(99910123) || fwBlocked(10124) {
		t.Fatal("rules for app id")
	}
}

// ---- end-to-end tests ----

// phone is a user-space TCP/IP stack standing in for the apps: its packets go through a
// socket pair that plays the VPN interface.
type phone struct {
	net  *netstack.Net
	fd   int
	stop chan struct{}
}

func newPhone(t *testing.T, addrs ...string) *phone { return newPhoneMTU(t, 1400, addrs...) }

func newPhoneMTU(t *testing.T, mtu int, addrs ...string) *phone {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	var local []netip.Addr
	for _, a := range addrs {
		local = append(local, netip.MustParseAddr(a))
	}
	dev, tnet, err := netstack.CreateNetTUN(local, []netip.Addr{VirtualDNS}, mtu)
	if err != nil {
		t.Fatal(err)
	}
	ph := &phone{net: tnet, fd: fds[0], stop: make(chan struct{})}
	side := os.NewFile(uintptr(fds[1]), "phone")
	go func() { // phone -> engine
		bufs := [][]byte{make([]byte, 65536)}
		sizes := []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			if n > 0 {
				side.Write(bufs[0][:sizes[0]])
			}
		}
	}()
	go func() { // engine -> phone
		buf := make([]byte, 65536)
		for {
			n, err := side.Read(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			dev.Write([][]byte{pkt}, 0)
		}
	}()
	t.Cleanup(func() { Stop(); dev.Close(); side.Close() })
	return ph
}

func hostIP(t *testing.T) netip.Addr {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok && n.IP.To4() != nil && !ip.IsLoopback() {
				return ip
			}
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return netip.Addr{}
}

func echoServer(t *testing.T, ip netip.Addr) netip.AddrPort {
	l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func resetState(uid int) {
	SetUIDFunc(func(int, netip.AddrPort, netip.AddrPort) int { return uid })
	SetOptions(`{"adblock":true,"sni":true,"blockQuic":true,"dns":["127.0.0.1"],"log":true}`)
	SetRules(`{}`)
	SetRoutes(`{"mode":0}`)
	b := NewBlocklist()
	b.BlockDomain("ads.example.com")
	blocklist.Store(b)
	onWifi.Store(true)
}

func dialEcho(ph *phone, target netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ph.net.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := strings.Repeat("aspida", 20000) // ~120 KB
	go c.Write([]byte(msg))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != msg {
		return fmt.Errorf("echo mismatch")
	}
	return nil
}

func TestDirectMode(t *testing.T) {
	resetState(10123)
	ip := hostIP(t)
	echo := echoServer(t, ip)
	ph := newPhone(t, "10.111.222.1")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}

	if err := dialEcho(ph, echo); err != nil {
		t.Fatalf("allowed connection: %v", err)
	}

	// The app gets blocked: new connections are refused.
	SetRules(`{"10123":{"w":true,"m":false}}`)
	if err := dialEcho(ph, echo); err == nil {
		t.Fatal("blocked app could connect")
	}
	// Blocked on mobile only, and we are on Wi-Fi.
	SetRules(`{"10123":{"w":false,"m":true}}`)
	if err := dialEcho(ph, echo); err != nil {
		t.Fatalf("mobile-only rule on wifi: %v", err)
	}
	SetRules(`{}`)

	// HTTPS to a blocked server name is reset.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ph.net.DialContext(ctx, "tcp", echo.String())
	if err != nil {
		t.Fatal(err)
	}
	big := []string{}
	for i := 0; i < 60; i++ {
		big = append(big, fmt.Sprintf("proto-%02d-%s", i, strings.Repeat("x", 20)))
	}
	// A ClientHello larger than one packet, as modern browsers send.
	tc := tls.Client(c, &tls.Config{ServerName: "ads.example.com", InsecureSkipVerify: true, NextProtos: big})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err == nil {
		t.Fatal("TLS to blocked SNI succeeded")
	}
	tc.Close()

	// DNS: a blocked name is answered locally with 0.0.0.0.
	uc, err := ph.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(VirtualDNS, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.Write(dnsQueryMsg(7, "ads.example.com", dnsTypeA))
	uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("blocked dns: %v", err)
	}
	if _, addrs := dnsAnswers(buf[:n]); len(addrs) != 1 || !addrs[0].IsUnspecified() {
		t.Fatalf("blocked dns answer %v", addrs)
	}

	// Anything but DNS to the virtual DNS server is refused at once (Private DNS probing port 853).
	start := time.Now()
	if _, err := ph.net.DialContext(ctx, "tcp", netip.AddrPortFrom(VirtualDNS, 853).String()); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("port 853 on the virtual DNS: %v after %v", err, time.Since(start))
	}

	// QUIC (UDP 443) is refused at once, so the app switches to HTTPS without waiting.
	qc, err := ph.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(ip, 443))
	if err != nil {
		t.Fatal(err)
	}
	qc.Write([]byte("quic initial"))
	// The test stack reports the refusal on the next send (Android reports it at once).
	var refused error
	for i := 0; i < 20 && refused == nil; i++ {
		time.Sleep(25 * time.Millisecond)
		_, refused = qc.Write([]byte("quic again"))
	}
	if refused == nil || !strings.Contains(refused.Error(), "refused") {
		t.Fatalf("QUIC not refused: %v", refused)
	}
	qc.Close()

	// Without IPv6, IPv6 lookups get an empty answer at once.
	uc.Write(dnsQueryMsg(9, "news.example.com", dnsTypeAAAA))
	uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err = uc.Read(buf); err != nil || buf[3]&0x0f != 0 || binary.BigEndian.Uint16(buf[6:8]) != 0 {
		t.Fatalf("AAAA without IPv6: %x %v", buf[:n], err)
	}

	// Firefox's signal: no such name, so Firefox keeps using the phone's (filtered) DNS.
	uc.Write(dnsQueryMsg(8, firefoxCanary, dnsTypeA))
	uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = uc.Read(buf)
	if err != nil || buf[3]&0x0f != 3 {
		t.Fatalf("canary: rcode %d, %v", buf[3]&0x0f, err)
	}

	// QUIC allowed and checked: an allowed server name gets through, a blocked one is refused.
	SetOptions(`{"adblock":true,"sni":true,"blockQuic":false,"dns":["127.0.0.1"],"log":true}`)
	us, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 443)))
	if err != nil { // port 443 needs root (GitHub's runner); quic_test.go still checks the reading
		t.Logf("QUIC end-to-end skipped: %v", err)
		us = nil
	}
	quicNames := []string{"news.example.com", "ads.example.com"}
	if us == nil {
		quicNames = nil
	} else {
		defer us.Close()
	}
	go func() {
		if us == nil {
			return
		}
		b := make([]byte, 2000)
		for {
			n, from, err := us.ReadFromUDP(b)
			if err != nil {
				return
			}
			us.WriteToUDP(b[:n], from)
		}
	}()
	for i, name := range quicNames {
		qc, err := ph.net.DialUDPAddrPort(netip.MustParseAddrPort(fmt.Sprintf("10.111.222.1:%d", 41000+i)), netip.AddrPortFrom(ip, 443))
		if err != nil {
			t.Fatal(err)
		}
		dcid := []byte{1, 2, 3, 4, 5, 6, 7, byte(i)}
		for _, d := range clientInitials(t, quicV1, dcid, name) {
			qc.Write(d)
		}
		qc.SetReadDeadline(time.Now().Add(time.Second))
		_, err = qc.Read(buf)
		if blocked := name == "ads.example.com"; blocked != (err != nil) {
			t.Fatalf("QUIC to %s: %v\n%s", name, err, Events(0))
		}
		qc.Close()
	}

	ev := Events(0)
	if us != nil && !strings.Contains(ev, `"k":"udp","h":"ads.example.com","a":"`+ip.String()+`","p":443,"x":4`) {
		t.Errorf("log lacks the QUIC block: %s", ev)
	}
	for _, want := range []string{`"x":1`, `"x":4`, `"k":"dns","h":"ads.example.com"`} {
		if !strings.Contains(ev, want) {
			t.Errorf("log lacks %s: %s", want, ev)
		}
	}
}

func TestDirectDNSForward(t *testing.T) {
	resetState(10123)
	// A fake upstream DNS server on port 53 (needs root); skipped otherwise.
	ip := hostIP(t)
	pc, err := net.ListenPacket("udp", netip.AddrPortFrom(ip, 53).String())
	if err != nil {
		t.Skip("cannot listen on port 53:", err)
	}
	defer pc.Close()
	SetOptions(fmt.Sprintf(`{"adblock":true,"dns":["%s"],"log":true}`, ip))
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, _ := parseDNSQuery(buf[:n])
			r := blockedDNSResponse(buf[:n], q) // shape of an answer
			copy(r[len(r)-4:], []byte{93, 184, 216, 34})
			pc.WriteTo(r, from)
		}
	}()
	ph := newPhone(t, "10.111.222.1")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	addrs, err := ph.net.LookupHost("example.com")
	if err != nil || len(addrs) == 0 || addrs[0] != "93.184.216.34" {
		t.Fatalf("lookup through upstream: %v %v", addrs, err)
	}
	// The debug log counts the answer and its time.
	var dg struct {
		DNS struct {
			Answered int64 `json:"answered"`
			Time     struct {
				Count int64 `json:"count"`
			} `json:"answer_time"`
		} `json:"dns"`
		Running bool `json:"engine_running"`
	}
	if err := json.Unmarshal([]byte(Diagnostics()), &dg); err != nil || !dg.Running || dg.DNS.Answered == 0 || dg.DNS.Time.Count == 0 {
		t.Fatalf("diagnostics: %+v %v\n%s", dg, err, Diagnostics())
	}
}

func genKey() (priv, pub [32]byte) {
	f, _ := os.Open("/dev/urandom")
	io.ReadFull(f, priv[:])
	f.Close()
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
	copy(pub[:], p)
	return
}

func TestWireGuardMode(t *testing.T) {
	resetState(10200)
	// The "server": a WireGuard peer on localhost with its own TCP/IP stack and an echo service.
	sPriv, sPub := genKey()
	cPriv, cPub := genKey()
	sdev, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(sdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "srv "))
	defer server.Close()
	uapiS := fmt.Sprintf("private_key=%s\nlisten_port=51999\npublic_key=%s\nallowed_ip=10.66.0.2/32\n",
		hex.EncodeToString(sPriv[:]), hex.EncodeToString(cPub[:]))
	if err := server.IpcSet(uapiS); err != nil {
		t.Fatal(err)
	}
	server.Up()
	port := "51999"
	l, err := snet.ListenTCP(&net.TCPAddr{Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	ph := newPhone(t, "10.66.0.2")
	uapiC := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		hex.EncodeToString(cPriv[:]), hex.EncodeToString(sPub[:]), port)
	if err := Start(ph.fd, 1420, uapiC, false); err != nil {
		t.Fatal(err)
	}
	if err := dialEcho(ph, netip.MustParseAddrPort("10.66.0.1:7")); err != nil {
		t.Fatalf("through tunnel: %v", err)
	}
	if s := WGStatus(); !strings.Contains(s, `"tunnel":true`) || strings.Contains(s, `"handshake":0`) {
		t.Fatalf("status %s", s)
	}
	// A new local port (what Aspida does when the server stops answering one connection):
	// the tunnel keeps working, and the server now sees the phone at another port.
	peerPort := func() string {
		g, _ := server.IpcGet()
		for _, l := range strings.Split(g, "\n") {
			if strings.HasPrefix(l, "endpoint=") {
				return l
			}
		}
		return ""
	}
	before := peerPort()
	time.Sleep(5100 * time.Millisecond) // WireGuard sends at most one greeting per 5 s
	if !WGNewPort() {
		t.Fatal("new port failed")
	}
	// The new port greets the server by itself, before any app sends anything.
	greeted := false
	for i := 0; i < 30 && !greeted; i++ {
		time.Sleep(100 * time.Millisecond)
		p := peerPort()
		greeted = p != "" && p != before
	}
	if !greeted {
		t.Fatal("server did not hear from the new port by itself")
	}
	if err := dialEcho(ph, netip.MustParseAddrPort("10.66.0.1:7")); err != nil {
		t.Fatalf("through tunnel after a new port: %v", err)
	}
	if after := peerPort(); after == before || after == "" {
		t.Fatalf("server sees the same port: %s → %s", before, after)
	}
	// Split tunneling: with the tunnel on, an app outside it reaches the network directly,
	// and an app inside it can only reach what is behind the tunnel.
	direct := echoServer(t, hostIP(t))
	if err := dialEcho(ph, direct); err == nil {
		t.Fatal("tunnel app reached the network outside the tunnel")
	}
	SetRoutes(`{"mode":2,"uids":[10200]}`) // every app except this one
	if err := dialEcho(ph, direct); err != nil {
		t.Fatalf("app outside the tunnel: %v", err)
	}
	SetRoutes(`{"mode":1,"uids":[10999]}`) // only another app
	if err := dialEcho(ph, direct); err != nil {
		t.Fatalf("app not picked for the tunnel: %v", err)
	}
	SetRoutes(`{"mode":1,"uids":[10200]}`) // only this one
	if err := dialEcho(ph, netip.MustParseAddrPort("10.66.0.1:7")); err != nil {
		t.Fatalf("picked app through the tunnel: %v", err)
	}
	SetRoutes(`{"mode":0}`)

	SetRules(`{"10200":{"w":true,"m":true}}`)
	if err := dialEcho(ph, netip.MustParseAddrPort("10.66.0.1:7")); err == nil {
		t.Fatal("blocked app reached the tunnel")
	}
	// A network with a small MTU (some mobile networks): TCP through the tunnel is resized.
	SetRules(`{}`)
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"pathMtu":1280}`)
	if err := dialEcho(ph, netip.MustParseAddrPort("10.66.0.1:7")); err != nil {
		t.Fatalf("tunnel on a small network: %v", err)
	}
	if strings.Contains(Diagnostics(), `"tcp_resized": 0`) {
		t.Fatalf("MSS not clamped: %s", Diagnostics())
	}
	// HTTPS filtering for a browser that uses the tunnel: Aspida's own connection to the site
	// goes through the tunnel too.
	site := newTestSite(t, "site.test")
	hl, err := snet.ListenTCP(&net.TCPAddr{Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	site.serve(t, hl)
	aspidaCA := setupHTTPSFilter(t, site, 10200, `,"tunAddrs":["10.66.0.2/32"]`)
	checkFiltering(t, browser(ph, netip.MustParseAddrPort("10.66.0.1:443"), "site.test", aspidaCA), "https://site.test")
	if !strings.Contains(Diagnostics(), `"https_filtered_connections": `) || strings.Contains(Diagnostics(), `"https_filtered_connections": 0`) {
		t.Fatalf("not counted: %s", Diagnostics())
	}

	if strings.Contains(Diagnostics(), `"handshakes_ok": 0`) {
		t.Fatalf("handshake not counted: %s", Diagnostics())
	}
	_ = base64.StdEncoding
}
