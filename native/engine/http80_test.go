package engine

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHTTPHost(t *testing.T) {
	for in, want := range map[string]string{
		"GET /pagead/js/a.js HTTP/1.1\r\nHost: Ads.Example.com\r\nUser-Agent: x\r\n\r\n": "ads.example.com",
		"POST /x HTTP/1.1\r\nhost: ads.example.com:8080\r\n\r\n":                          "ads.example.com",
		"GET / HTTP/1.1\r\nUser-Agent: x\r\n":                                             "", // Host not in this piece
		"\x16\x03\x01 not http":                                                           "",
		"SSH-2.0-OpenSSH\r\n":                                                             "",
		"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n":                                         "1.2.3.4",
	} {
		if got := httpHost([]byte(in)); got != want {
			t.Errorf("httpHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// Plain HTTP (port 80) to a blocked server is stopped by its Host line, like HTTPS by its name.
func TestPlainHTTPBlockedByHost(t *testing.T) {
	list := filepath.Join(t.TempDir(), "l.txt")
	os.WriteFile(list, []byte("||ads.example^\n"), 0o644)
	if _, err := LoadBlocklist(fmt.Sprintf(`{"files":[%q]}`, list)); err != nil {
		t.Fatal(err)
	}
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"]}`)
	r, w, _ := os.Pipe()
	go io.Copy(io.Discard, r)
	defer w.Close()
	e := &Engine{tun: w, flows: map[flowKey]*flow{}, names: map[netip.Addr]string{}}
	src := netip.MustParseAddrPort("10.0.0.2:40001")
	dst := netip.MustParseAddrPort("203.0.113.9:80")
	f := &flow{uid: 10600}
	f.last.Store(time.Now().Unix())
	e.flows[flowKey{protoTCP, src, dst}] = f
	func() {
		// This bare test engine has no way out, so closing the server side panics after the
		// decision is made; only the decision is checked here.
		defer func() { recover() }()
		e.outbound(tcpPkt(src, dst, tcpACK, []byte("GET /pagead/js/adsbygoogle.js HTTP/1.1\r\nHost: pagead.ads.example\r\n\r\n")))
	}()
	if f.blocked != ActSNI {
		t.Fatalf("plain HTTP to a blocked server not stopped (blocked=%d)", f.blocked)
	}
}

// Answers that differ between apps are not kept in Android's shared DNS cache.
func TestSharedRiskTTL(t *testing.T) {
	dir := t.TempDir()
	base, app := filepath.Join(dir, "b.txt"), filepath.Join(dir, "a.txt")
	os.WriteFile(base, []byte("||plain-ad.example^\n||standin-ad.example^\n||standin-ad.example/js/ad.js$script,redirect=noop.js\n"), 0o644)
	os.WriteFile(app, []byte("||telemetry.example^\n"), 0o644)
	if _, err := LoadBlocklist(fmt.Sprintf(`{"files":[%q],"appFiles":[%q],"pages":true}`, base, app)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { appList.Store(nil); pageFilter.Store(nil) })
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"]}`)
	for name, want := range map[string]bool{
		"plain-ad.example":   false, // blocked for everyone: same answer, may be cached
		"standin-ad.example": true,  // filtered browsers reach it for stand-ins
		"telemetry.example":  true,  // apps-only list
		"news.example":       false, // allowed for everyone
	} {
		if got := sharedRisk(name); got != want {
			t.Errorf("sharedRisk(%s) = %v, want %v", name, got, want)
		}
	}
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, encodeName("standin-ad.example")...)
	q = append(q, 0, 1, 0, 1)
	pq, err := parseDNSQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	if resp := blockedDNSResponse(q, pq); binary.BigEndian.Uint32(resp[len(resp)-10:len(resp)-6]) != 0 {
		t.Error("blocked answer for a stand-in server should have TTL 0")
	}

	// A real answer: two A records (TTL 300) and an OPT record whose flags must stay.
	msg := append([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 1}, encodeName("standin-ad.example")...)
	msg = append(msg, 0, 1, 0, 1)
	for _, ip := range [][]byte{{1, 2, 3, 4}, {5, 6, 7, 8}} {
		msg = append(msg, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4)
		msg = append(msg, ip...)
	}
	msg = append(msg, 0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0) // OPT: DO flag in the "TTL"
	if !zeroTTLs(msg) {
		t.Fatal("nothing changed")
	}
	name, addrs := dnsAnswers(msg)
	if name != "standin-ad.example" || len(addrs) != 2 {
		t.Fatalf("answer broken: %s %v", name, addrs)
	}
	off := 12 + len(encodeName("standin-ad.example")) + 4
	for i := 0; i < 2; i++ {
		if ttl := binary.BigEndian.Uint32(msg[off+6 : off+10]); ttl != 0 {
			t.Errorf("record %d TTL %d", i, ttl)
		}
		off += 16
	}
	if binary.BigEndian.Uint32(msg[off+5:off+9]) != 0x8000 {
		t.Error("OPT flags changed")
	}
}

func encodeName(n string) []byte {
	var b []byte
	for _, l := range splitDots(n) {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func splitDots(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}
