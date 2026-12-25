// Package engine is Aspida's network engine. It reads every packet that apps send into the
// VPN interface, decides per app and per DNS name whether it may pass, and hands the allowed
// packets either to WireGuard or, without a tunnel, to a user-space TCP/IP stack that opens
// normal sockets for them (the app itself is excluded from its own VPN, so those sockets go
// straight to the network).
package engine

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// VirtualDNS is the DNS server address given to Android. Queries to it are filtered and then
// sent on to the real (upstream) server.
var VirtualDNS = netip.MustParseAddr("10.111.222.3")

// Options are the settings of the filter.
type Options struct {
	AdBlock   bool     `json:"adblock"`
	SNI       bool     `json:"sni"`
	BlockQUIC bool     `json:"blockQuic"`
	PathMTU   int      `json:"pathMtu"` // MTU of the real network (0: unknown)
	NetIPv6   bool     `json:"netIpv6"` // the real network has IPv6 (for apps outside the tunnel)
	DNS       []string `json:"dns"`
	// Log records each connection and DNS lookup; when off only the counters are kept.
	Log bool `json:"log"`
	// HTTPS filtering for the browsers listed (app ids).
	HTTPS    bool  `json:"https"`
	HTTP     bool  `json:"http"` // plain web pages (port 80) in the same browsers
	Browsers []int `json:"browsers"`
	// BlockDoH stops apps from using their own encrypted DNS, so every lookup is filtered.
	BlockDoH bool `json:"blockDoh"`
	// The phone's addresses in the WireGuard tunnel (for Aspida's own connections through it).
	TunAddrs []string `json:"tunAddrs"`
}

// Route modes: which apps go through the WireGuard tunnel.
const (
	RouteAll    = 0 // every app
	RouteOnly   = 1 // only the listed apps
	RouteExcept = 2 // every app except the listed ones
)

type routeCfg struct {
	mode int
	uids map[int]bool
}

// SetRoutes chooses which apps use the tunnel: {"mode":1,"uids":[10123,10456]}.
func SetRoutes(js string) error {
	var in struct {
		Mode int   `json:"mode"`
		UIDs []int `json:"uids"`
	}
	if err := json.Unmarshal([]byte(js), &in); err != nil {
		return err
	}
	r := &routeCfg{mode: in.Mode, uids: map[int]bool{}}
	for _, u := range in.UIDs {
		r.uids[u%100000] = true
	}
	routes.Store(r)
	return nil
}

// viaTunnel tells whether an app's new connections go through WireGuard.
func viaTunnel(uid int) bool {
	r := routes.Load()
	if r == nil || r.mode == RouteAll {
		return true
	}
	listed := uid >= 0 && r.uids[uid%100000]
	if r.mode == RouteOnly {
		return listed
	}
	return !listed
}

// Rule blocks an app (by Linux UID) on Wi-Fi and/or mobile data.
type Rule struct {
	Wifi   bool `json:"w"`
	Mobile bool `json:"m"`
}

// UIDFunc finds the app (UID) that owns a connection; -1 if unknown.
type UIDFunc func(proto int, src, dst netip.AddrPort) int

// Shared state: kept between starts so settings and the log survive reconnects.
var (
	opts      atomic.Pointer[Options]
	rules     atomic.Pointer[map[int]Rule]
	blocklist atomic.Pointer[Blocklist]
	// appList: lists only for apps (and browsers Aspida doesn't filter), with their own
	// exceptions; filtered browsers keep uBlock's lists alone.
	appList atomic.Pointer[Blocklist]
	onWifi  atomic.Bool
	routes  atomic.Pointer[routeCfg]
	uidFunc atomic.Pointer[UIDFunc]
	Log     = newEventLog()

	mu      sync.Mutex
	current *Engine
)

func init() {
	opts.Store(&Options{AdBlock: true, SNI: true})
	r := map[int]Rule{}
	rules.Store(&r)
	blocklist.Store(NewBlocklist())
	onWifi.Store(true)
}

type flowKey struct {
	proto    uint8
	src, dst netip.AddrPort
}

type flow struct {
	uid      int
	last     atomic.Int64
	sniDone  bool
	blocked  int // a fixed block (QUIC, SNI); 0 if none
	fwLogged bool
	closing  atomic.Bool
	tunnel   bool         // sent through WireGuard (else straight to the network)
	filter   bool         // HTTPS filtering: ends in Aspida, which opens its own connection
	logged   bool         // the connection is in the log (TCP to 443 is logged once its server name is known)
	appData  atomic.Int64 // filtered connections: bytes the app sent (for the debug log)
	appSNI   atomic.Value // filtered connections: server name seen in the app's ClientHello
	refused  atomic.Bool  // filtered connections: the app was told to stop (ad server)

	// The TLS ClientHello is collected over up to a few segments: modern browsers send one
	// larger than a packet, and the server name may be in the second part.
	hello     []byte
	helloNext uint32
	helloSeen int

	// QUIC: the first datagrams are held until the server name is known, so a blocked server
	// never gets the request.
	quic      *quicHello
	quicHeld  [][]byte
	quicStart time.Time
}

// feedHello adds a TCP segment to the ClientHello being collected. done means no more
// segments are needed; sni is the server name if one was found.
func (f *flow) feedHello(p *packet) (sni string, done bool) {
	f.helloSeen++
	if f.hello == nil {
		if p.payload[0] != 22 { // not a TLS handshake record
			if p.dport == 80 {
				return httpHost(p.payload), true // plain HTTP: the Host line names the server
			}
			return "", true
		}
		f.helloNext = p.seq
	}
	if p.seq == f.helloNext {
		f.hello = append(f.hello, p.payload...)
		f.helloNext += uint32(len(p.payload))
	}
	if len(f.hello) >= 5 {
		need := 5 + int(binary.BigEndian.Uint16(f.hello[3:5]))
		if len(f.hello) >= need || len(f.hello) > 32*1024 {
			sni = parseSNI(f.hello)
			f.hello = nil
			return sni, true
		}
	}
	if f.helloSeen >= 8 { // lost or out of order: give up on this connection
		f.hello = nil
		return "", true
	}
	return "", false
}

type natKey struct {
	proto  int
	client netip.AddrPort
}

type natEntry struct {
	upstream netip.Addr
	at       int64
}

// Engine is one running VPN session.
type Engine struct {
	mtu       int
	startedAt time.Time
	tun       *os.File
	tunMu     sync.Mutex
	direct    *directSink // apps not in the tunnel, or every app without one
	wg        *wgSink
	v6        bool
	closed    atomic.Bool
	done      chan struct{}
	flowsMu   sync.Mutex
	flows     map[flowKey]*flow
	namesMu   sync.Mutex
	names     map[netip.Addr]string
	natMu     sync.Mutex
	nat       map[natKey]natEntry
	tnet      atomic.Pointer[tunnelNet] // Aspida's own connections through the tunnel
}

// Start runs the engine on a VPN interface. wgConfig is a WireGuard UAPI configuration;
// empty means no tunnel. v6 tells whether IPv6 traffic may be forwarded.
func Start(fd, mtu int, wgConfig string, v6 bool) error {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		current.stop()
		current = nil
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	e := &Engine{
		tun:   os.NewFile(uintptr(fd), "tun"),
		v6:    v6,
		done:  make(chan struct{}),
		flows: map[flowKey]*flow{},
		names: map[netip.Addr]string{},
		nat:   map[natKey]natEntry{},
	}
	if mtu <= 0 {
		mtu = 1500
	}
	e.mtu, e.startedAt = mtu, time.Now()
	d, err := newDirectSink(e, mtu)
	if err != nil {
		e.tun.Close()
		return err
	}
	e.direct = d
	if wgConfig != "" {
		s, err := newWGSink(e, mtu, wgConfig)
		if err != nil {
			d.Close()
			e.tun.Close()
			return err
		}
		e.wg = s
	}
	go e.readLoop()
	go e.sweeper()
	current = e
	return nil
}

// Stop ends the running session.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		current.stop()
		current = nil
	}
}

func (e *Engine) stop() {
	if e.closed.Swap(true) {
		return
	}
	close(e.done)
	e.tun.Close()
	e.direct.Close()
	if e.wg != nil {
		e.wg.Close()
	}
	if tn := e.tnet.Load(); tn != nil {
		tn.close()
	}
}

// send passes a packet on: through the tunnel if wanted and there is one, else straight out.
func (e *Engine) send(tunnel bool, pkt []byte) {
	if tunnel && e.wg != nil {
		e.wg.Send(pkt)
	} else {
		e.direct.Send(pkt)
	}
}

// SetOptions replaces the filter settings (JSON Options).
func SetOptions(js string) error {
	o := &Options{}
	if err := json.Unmarshal([]byte(js), o); err != nil {
		return err
	}
	opts.Store(o)
	return nil
}

// SetRules replaces the app rules: {"10123":{"w":true,"m":false}, ...}.
func SetRules(js string) error {
	raw := map[string]Rule{}
	if err := json.Unmarshal([]byte(js), &raw); err != nil {
		return err
	}
	r := make(map[int]Rule, len(raw))
	for k, v := range raw {
		uid, err := strconv.Atoi(k)
		if err != nil {
			continue
		}
		if v.Wifi || v.Mobile {
			r[uid] = v
		}
	}
	rules.Store(&r)
	return nil
}

// LoadBlocklist reads the given list files plus the user's own entries and makes them the
// active block list. It returns the number of blocked entries.
func LoadBlocklist(js string) (int, error) {
	var in struct {
		Files    []string `json:"files"`
		AppFiles []string `json:"appFiles"`
		Block    []string `json:"block"`
		Allow    []string `json:"allow"`
		Pages    bool     `json:"pages"` // also the rules inside pages (for HTTPS filtering)
	}
	if err := json.Unmarshal([]byte(js), &in); err != nil {
		return 0, err
	}
	bad := badfilters(in.Files)
	b := NewBlocklist()
	b.bad = bad
	for _, f := range in.Files {
		_ = b.AddFile(f)
	}
	if in.Pages {
		pf := NewPageFilter()
		pf.bad = bad
		for _, f := range in.Files {
			_ = pf.AddFile(f)
		}
		pageFilter.Store(pf)
	} else {
		pageFilter.Store(nil)
	}
	for _, d := range in.Block {
		b.BlockDomain(d)
	}
	for _, d := range in.Allow {
		b.AllowDomain(d)
	}
	var a *Blocklist
	if len(in.AppFiles) > 0 {
		a = NewBlocklist()
		for _, f := range in.AppFiles {
			_ = a.AddFile(f)
		}
		for _, d := range in.Allow {
			a.AllowDomain(d)
		}
	}
	blocklist.Store(b)
	appList.Store(a)
	return b.Size() + a.extra(b), nil
}

// blockedFor tells whether a list blocks this name. The "Apps and phone" lists are kept apart
// (their exceptions only undo their own blocks) but count for every app and browser.
func blockedFor(uid int, name string) bool {
	return blocklist.Load().Blocked(name) || appList.Load().Blocked(name)
}

// listsAllow tells whether a list or the user allows this exact name (an exception), so a
// tracker behind it is left alone too (as uBlock does).
func listsAllow(name string) bool {
	return blocklist.Load().allowed(name) || appList.Load().allowed(name)
}

// CNAME following, as uBlock Origin does in Firefox: a site's own name that is really another
// company's tracker ("data.shop.example" → "shop.tracker.com") is blocked when that company's
// server is. Like uBlock it is done only for the files a page loads in browsers Aspida
// filters, never for the page itself: marketing pages and links in emails often sit on such
// names. Names of the same site, and names a list or the user allows, are left alone. Other
// apps rely on the "Apps and phone" list, which names known cloaked trackers.

var (
	cnameMu sync.Mutex
	cnameOf = map[string]cnameEntry{}
)

type cnameEntry struct {
	targets []string
	until   int64
}

// noteCNAMEs keeps the names a DNS answer points to, for a few minutes.
func noteCNAMEs(name string, answer []byte) {
	t := dnsCNAMEs(answer)
	if len(t) == 0 {
		return
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	cnameMu.Lock()
	if len(cnameOf) > 20000 {
		cnameOf = map[string]cnameEntry{}
	}
	cnameOf[name] = cnameEntry{t, time.Now().Unix() + 600}
	cnameMu.Unlock()
}

// cloakedTracker returns the tracker a name points to, or "".
func cloakedTracker(name string) string {
	o := opts.Load()
	if o == nil || !o.AdBlock {
		return ""
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	cnameMu.Lock()
	e, ok := cnameOf[name]
	cnameMu.Unlock()
	if !ok || e.until < time.Now().Unix() || blockedFor(0, name) || listsAllow(name) {
		return ""
	}
	for _, t := range e.targets {
		if sameSite(t, name) {
			continue
		}
		if blockedFor(0, t) && !pageFilter.Load().HandlesServer(t) {
			return t
		}
	}
	return ""
}

// answerRisk tells whether a DNS answer must stay out of Android's shared cache (see sharedRisk),
// also through the names it points to.
func answerRisk(name string, answer []byte) bool {
	if sharedRisk(name) {
		return true
	}
	for _, t := range dnsCNAMEs(answer) {
		if sharedRisk(t) {
			return true
		}
	}
	return false
}

// CountList tells how many servers a single list file blocks here (rules for parts of pages don't count).
func CountList(path string) int {
	b := NewBlocklist()
	if err := b.AddFile(path); err != nil {
		return -1
	}
	return b.Size()
}

// SetWifi tells whether the phone is on Wi-Fi (true) or mobile data (false).
func SetWifi(wifi bool) { onWifi.Store(wifi) }

// SetUIDFunc sets how connections are matched to apps.
func SetUIDFunc(f UIDFunc) { uidFunc.Store(&f) }

// Events returns the log entries after seq as JSON.
func Events(since int64) string { return Log.since(since) }

// Stats returns totals and per-app counters as JSON.
func Stats() string { return Log.statsJSON() }

// ClearLog empties the list of connections (the counters stay).
func ClearLog() { Log.clear() }

// ResetStats sets all counters back to zero.
func ResetStats() { Log.resetStats() }

// RestoreStats adds saved counters (from Stats) to the current ones.
func RestoreStats(js string) error { return Log.restore(js) }

// Blocked tells whether a name is on the active block list (used by the app's "test a domain").
func Blocked(name string) bool {
	return blocklist.Load().Blocked(name) || appList.Load().Blocked(name)
}

// WGStatus describes the tunnel as JSON.
func WGStatus() string {
	mu.Lock()
	e := current
	mu.Unlock()
	st := map[string]any{"running": e != nil, "tunnel": false}
	if e != nil && e.wg != nil {
		st["tunnel"] = true
		for k, v := range e.wg.status() {
			st[k] = v
		}
	}
	b, _ := json.Marshal(st)
	return string(b)
}

// WGNewPort moves WireGuard to a new local port (see wgSink.newPort).
func WGNewPort() bool {
	mu.Lock()
	e := current
	mu.Unlock()
	if e == nil || e.wg == nil {
		return false
	}
	return e.wg.newPort() == nil
}

// Running tells whether a session is active.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil
}

var errClosed = errors.New("closed")

func (e *Engine) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, err := e.tun.Read(buf)
		if err != nil {
			if e.closed.Load() {
				return
			}
			if errors.Is(err, os.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n == 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		e.safely(func() { e.outbound(pkt) })
	}
}

func (e *Engine) writeTun(pkt []byte) {
	if e.closed.Load() {
		return
	}
	e.tunMu.Lock()
	if _, err := e.tun.Write(pkt); err != nil {
		diag.tunWriteErrors.Add(1)
	}
	e.tunMu.Unlock()
}

func lookupUID(p *packet) int {
	f := uidFunc.Load()
	if f == nil {
		return -1
	}
	return (*f)(p.proto, p.srcAP(), p.dstAP())
}

func fwBlocked(uid int) bool {
	if uid < 0 {
		return false
	}
	// Apps in other users (dual apps, second space, work profile) have UID user*100000 + app id.
	r, ok := (*rules.Load())[uid%100000]
	if !ok {
		return false
	}
	if onWifi.Load() {
		return r.Wifi
	}
	return r.Mobile
}

func upstreamDNS() netip.Addr {
	for _, s := range opts.Load().DNS {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			return a
		}
	}
	return netip.MustParseAddr("1.1.1.1")
}

func kindOf(proto int) string {
	if proto == protoTCP {
		return "tcp"
	}
	return "udp"
}

// outbound handles a packet from an app.
func (e *Engine) outbound(pkt []byte) {
	diag.pktsFromApps.Add(1)
	p, ok := parsePacket(pkt)
	if !ok {
		return
	}
	if p.ver == 6 && !e.v6 {
		diag.v6Refused.Add(1)
		// No IPv6 in the tunnel: refuse quickly so apps use IPv4 (and nothing leaks).
		// QUIC and other UDP get "unreachable" so browsers don't wait for an answer over IPv6.
		if p.l4Len > 0 {
			e.refuse(&p, nil)
		}
		return
	}
	if p.proto != protoTCP && p.proto != protoUDP || p.l4Len == 0 {
		e.send(true, pkt) // ping, fragments: the tunnel when there is one
		return
	}
	if p.proto == protoUDP && p.dport == 53 {
		e.dnsQuery(&p, pkt)
		return
	}
	if p.dst == VirtualDNS {
		if p.dport == 53 { // DNS over TCP: passed on unfiltered (rare, for large answers)
			e.natOut(&p, pkt)
			e.send(true, pkt) // all DNS goes through the tunnel when there is one
		} else {
			// e.g. Android's "Private DNS: automatic" trying DNS-over-TLS on port 853: refuse at once
			// so it falls back to normal (filtered) DNS without waiting.
			e.refuse(&p, nil)
		}
		return
	}

	key := flowKey{uint8(p.proto), p.srcAP(), p.dstAP()}
	e.flowsMu.Lock()
	f := e.flows[key]
	e.flowsMu.Unlock()
	if f == nil {
		f = e.newFlow(&p, key)
	}
	f.last.Store(time.Now().Unix())

	if p.ver == 6 && !f.tunnel && e.wg != nil && !opts.Load().NetIPv6 {
		// Outside the tunnel, on a network without IPv6: refuse at once instead of trying.
		diag.v6Refused.Add(1)
		e.refuse(&p, nil)
		f.closing.Store(true)
		return
	}

	if f.blocked == 0 && fwBlocked(f.uid) {
		if !f.fwLogged {
			f.fwLogged = true
			Log.add(Event{UID: f.uid, Kind: kindOf(p.proto), Host: e.nameOf(p.dst), Addr: p.dst.String(), Port: int(p.dport), Act: ActFirewall})
		}
		e.refuse(&p, nil)
		f.closing.Store(true) // stopped: leaves the table soon
		return
	}
	if f.blocked != 0 {
		e.refuse(&p, nil)
		f.closing.Store(true)
		return
	}
	if p.proto == protoTCP && !f.sniDone && len(p.payload) > 0 {
		sni, done := f.feedHello(&p)
		f.sniDone = done
		if sni != "" {
			e.rememberName(p.dst, sni)
			if f.filter && p.dport != 80 {
				f.appSNI.Store(sni)
			}
			o := opts.Load()
			act := ActAllowed
			if o.AdBlock && o.SNI && blockedFor(f.uid, sni) && !(f.filter && browserHandles(f.uid, sni)) &&
				!(p.dport == 80 && browserHandles(f.uid, sni)) {
				act = ActSNI
			} else if p.dport == 80 {
				// plain HTTP: only ad servers are checked here
			} else if o.BlockDoH && isDoHServer(sni) && !(f.filter && answersDoH(f.uid)) {
				act = ActDoH
			} else if o.BlockDoH && p.dport == 443 && isIPName(sni) && dohAddr(p.dst) {
				act = ActDoH // "https://8.8.8.8/dns-query"
			}
			if act != ActAllowed {
				f.blocked = act
				f.logged = true
				Log.add(Event{UID: f.uid, Kind: "tcp", Host: sni, Addr: p.dst.String(), Port: int(p.dport), Act: act})
				e.refuse(&p, f)
				return
			}
		}
		if done && sni == "" && p.dport == 443 && dohAddr(p.dst) {
			// Encrypted DNS straight to a DNS server's address, with no name to check.
			if o := opts.Load(); o.BlockDoH {
				f.blocked = ActDoH
				f.logged = true
				Log.add(Event{UID: f.uid, Kind: "tcp", Host: p.dst.String(), Addr: p.dst.String(), Port: int(p.dport), Act: ActDoH})
				e.refuse(&p, f)
				return
			}
		}
		if done && !f.logged {
			f.logged = true
			host := sni
			if host == "" {
				host = e.nameOf(p.dst)
			}
			Log.add(Event{UID: f.uid, Kind: "tcp", Host: host, Addr: p.dst.String(), Port: int(p.dport), Act: ActAllowed})
		}
	}
	if p.proto == protoUDP && p.dport == 443 && !f.sniDone {
		if f.quic == nil {
			f.quic = &quicHello{}
			f.quicStart = time.Now()
			diag.quicChecked.Add(1)
		}
		sni, done := f.quic.feed(p.payload)
		if !done {
			f.quicHeld = append(f.quicHeld, append([]byte(nil), pkt...))
			return
		}
		foreign := f.quic.foreign
		f.sniDone = true
		f.quic = nil
		if o := opts.Load(); foreign && o.AdBlock && o.SNI {
			// QUIC Aspida can't read: the app is sent back to normal HTTPS, where the
			// server's name is checked (it falls back at once).
			diag.quicForeign.Add(1)
			f.blocked = ActQUIC
			f.quicHeld = nil
			e.refuse(&p, f)
			return
		}
		if len(f.quicHeld) > 0 {
			diag.quicHold.add(time.Since(f.quicStart).Milliseconds())
		}
		if sni != "" {
			diag.quicNamed.Add(1)
		} else {
			diag.quicNoName.Add(1)
		}
		held := f.quicHeld
		f.quicHeld = nil
		if o := opts.Load(); sni == "" && o.BlockDoH && dohAddr(p.dst) {
			f.blocked = ActDoH
			Log.add(Event{UID: f.uid, Kind: "udp", Host: p.dst.String(), Addr: p.dst.String(), Port: int(p.dport), Act: ActDoH})
			e.refuse(&p, f)
			return
		}
		if sni != "" {
			e.rememberName(p.dst, sni)
			o := opts.Load()
			if o.BlockDoH && (isDoHServer(sni) || isIPName(sni) && dohAddr(p.dst)) {
				f.blocked = ActDoH
				Log.add(Event{UID: f.uid, Kind: "udp", Host: sni, Addr: p.dst.String(), Port: int(p.dport), Act: ActDoH})
				e.refuse(&p, f)
				return
			}
			if o.AdBlock && o.SNI && blockedFor(f.uid, sni) {
				f.blocked = ActSNI
				diag.quicBlocked.Add(1)
				Log.add(Event{UID: f.uid, Kind: "udp", Host: sni, Addr: p.dst.String(), Port: int(p.dport), Act: ActSNI})
				e.refuse(&p, f)
				return
			}
		}
		for _, h := range held {
			Log.bytes(f.uid, len(h), 0)
			e.send(f.tunnel, h)
		}
	}
	if p.proto == protoTCP && p.tcpFlags&(tcpFIN|tcpRST) != 0 {
		f.closing.Store(true)
	}
	if f.filter {
		f.appData.Add(int64(len(p.payload)))
	}
	Log.bytes(f.uid, len(pkt), 0)
	// Filtered HTTPS ends in Aspida's own network stack, which then connects (directly or
	// through the tunnel) itself.
	e.send(f.tunnel && !f.filter, pkt)
}

// refuse drops a packet; TCP gets a reset so the app stops at once. For a connection that had
// already started (f != nil), the network side is reset too.
func (e *Engine) refuse(p *packet, f *flow) {
	if f != nil {
		f.closing.Store(true) // stopped: leaves the table soon
	}
	if p.proto == protoUDP {
		if r := buildUnreachable(p); r != nil {
			diag.unreachableSent.Add(1)
			e.writeTun(r)
		}
		return
	}
	if p.proto != protoTCP || p.tcpFlags&tcpRST != 0 {
		return
	}
	diag.resetsSent.Add(1)
	if f != nil {
		f.refused.Store(true)
	}
	e.writeTun(buildRSTReply(p))
	if f != nil {
		e.send(f.tunnel, buildRSTForward(p))
	}
}

func (e *Engine) newFlow(p *packet, key flowKey) *flow {
	f := &flow{uid: lookupUID(p)}
	f.tunnel = e.wg != nil && viaTunnel(f.uid)
	o := opts.Load()
	act := ActAllowed
	switch {
	case fwBlocked(f.uid):
		act = ActFirewall
		f.fwLogged = true
	case p.proto == protoUDP && p.dport == 443 && (o.BlockQUIC || filtersHTTPS(f.uid)):
		// Filtered browsers use HTTPS over TCP, which Aspida can filter.
		act = ActQUIC
		f.blocked = ActQUIC
	case o.BlockDoH && p.dport == 853 && (p.proto == protoTCP || p.proto == protoUDP) && f.uid%100000 >= 10000:
		// (Android's own Private DNS, a system app, keeps working.)
		// DNS over TLS / QUIC to some other server: refused, so the app uses the normal DNS.
		act = ActDoH
		f.blocked = ActDoH
	case p.proto == protoTCP && p.dport == filterPort && p.tcpFlags&tcpSYN != 0 && filtersHTTPS(f.uid):
		f.filter = true
		diag.step("https_handed_over")
		diag.stepApp(f.uid)
	case p.proto == protoTCP && p.dport == httpPort && p.tcpFlags&tcpSYN != 0 && filtersHTTP(f.uid):
		f.filter = true
		diag.step("http_handed_over")
	case p.proto == protoTCP && p.dport != filterPort && p.tcpFlags&tcpSYN != 0 && browserHandles(f.uid, e.nameOf(p.dst)) && blockedByName(e.nameOf(p.dst)):
		// A server a list blocks by name that a filtered browser may reach only through the
		// HTTPS filter (see browserHandles): anything else to it stays blocked.
		act = ActAd
		f.blocked = ActAd
	}
	e.flowsMu.Lock()
	e.flows[key] = f
	e.flowsMu.Unlock()
	if p.proto == protoTCP && p.dport == 443 && act == ActAllowed {
		return f // logged once its server name is known
	}
	f.logged = true
	Log.add(Event{UID: f.uid, Kind: kindOf(p.proto), Host: e.nameOf(p.dst), Addr: p.dst.String(), Port: int(p.dport), Act: act})
	return f
}

func (e *Engine) dnsQuery(p *packet, pkt []byte) {
	q, err := parseDNSQuery(p.payload)
	if err != nil {
		e.natOut(p, pkt)
		e.send(true, pkt)
		return
	}
	if q.name == firefoxCanary {
		e.writeTun(buildUDP(p.dstAP(), p.srcAP(), nxdomainResponse(p.payload, q)))
		return
	}
	uid := lookupUID(p)
	if q.qtype == dnsTypeAAAA && !e.ipv6For(uid) {
		// No IPv6 on this app's way out: no IPv6 addresses either, so it connects over IPv4
		// straight away instead of trying IPv6 first.
		diag.aaaaSkipped.Add(1)
		e.writeTun(buildUDP(p.dstAP(), p.srcAP(), noAnswerResponse(p.payload, q)))
		return
	}
	if (q.qtype == dnsTypeHTTPS || q.qtype == dnsTypeSVCB) && filtersHTTPS(uid) {
		// No HTTPS records for filtered browsers: they carry the keys for encrypted server
		// names (ECH) and QUIC hints, which would get around the filter.
		e.writeTun(buildUDP(p.dstAP(), p.srcAP(), noAnswerResponse(p.payload, q)))
		return
	}
	act := ActAllowed
	o := opts.Load()
	if uid%100000 >= 10000 && fwBlocked(uid) {
		act = ActFirewall
	} else if o.BlockDoH && isDoHServer(q.name) && !answersDoH(uid) {
		act = ActDoH
	} else if o.AdBlock && blockedFor(uid, q.name) && !browserHandles(uid, q.name) {
		act = ActAd
	}
	Log.add(Event{UID: uid, Kind: "dns", Host: q.name, Act: act, QType: int(q.qtype)})
	if act != ActAllowed {
		resp := blockedDNSResponse(p.payload, q)
		e.writeTun(buildUDP(p.dstAP(), p.srcAP(), resp))
		return
	}
	dnsSent(p.srcAP(), p.payload, q.name, uid)
	e.natOut(p, pkt)
	e.send(true, pkt) // all DNS goes through the tunnel when there is one
}

// natOut sends queries for the virtual DNS server to the real one.
func (e *Engine) natOut(p *packet, pkt []byte) {
	if p.dst != VirtualDNS {
		return
	}
	up := upstreamDNS()
	setAddr(pkt, 4, false, up)
	fixChecksums(pkt)
	e.natMu.Lock()
	e.nat[natKey{p.proto, p.srcAP()}] = natEntry{up, time.Now().Unix()}
	e.natMu.Unlock()
}

// safely runs f; a bug in handling one odd packet must not take the whole app down.
func (e *Engine) safely(f func()) {
	defer func() {
		if r := recover(); r != nil {
			lastPanic.Store(fmt.Sprint(r))
			diag.problem("crash: %v", r)
		}
	}()
	f()
}

var lastPanic atomic.Value

// toTun handles a packet from the network to an app.
func (e *Engine) toTun(pkt []byte) {
	defer func() {
		if r := recover(); r != nil {
			lastPanic.Store(fmt.Sprint(r))
		}
	}()
	diag.pktsToApps.Add(1)
	p, ok := parsePacket(pkt)
	if ok && (p.proto == protoTCP || p.proto == protoUDP) && p.l4Len > 0 {
		if p.sport == 53 {
			e.natMu.Lock()
			n, found := e.nat[natKey{p.proto, p.dstAP()}]
			e.natMu.Unlock()
			if p.proto == protoUDP {
				dnsReceived(p.dstAP(), p.payload)
				if name, addrs := dnsAnswers(p.payload); name != "" {
					noteCNAMEs(name, p.payload)
					for _, a := range addrs {
						e.rememberName(a, name)
					}
					if answerRisk(name, p.payload) && zeroTTLs(p.payload) {
						fixChecksums(pkt)
					}
				}
			}
			if found && n.upstream == p.src && p.ver == 4 {
				setAddr(pkt, 4, true, VirtualDNS)
				fixChecksums(pkt)
			}
		} else {
			e.flowsMu.Lock()
			f := e.flows[flowKey{uint8(p.proto), p.dstAP(), p.srcAP()}]
			e.flowsMu.Unlock()
			if f != nil {
				Log.bytes(f.uid, 0, len(pkt))
			}
		}
	}
	e.writeTun(pkt)
}

func (e *Engine) rememberName(a netip.Addr, name string) {
	e.namesMu.Lock()
	if len(e.names) > 50000 {
		e.names = map[netip.Addr]string{}
	}
	e.names[a] = name
	e.namesMu.Unlock()
}

func (e *Engine) nameOf(a netip.Addr) string {
	e.namesMu.Lock()
	defer e.namesMu.Unlock()
	return e.names[a]
}

// sweepFlows removes finished and idle connections from the table.
func (e *Engine) sweepFlows(now int64) {
	e.flowsMu.Lock()
	for k, f := range e.flows {
		idle := now - f.last.Load()
		if f.closing.Load() && idle > 30 || k.proto == protoUDP && idle > 180 || idle > 1800 {
			delete(e.flows, k)
		}
	}
	e.flowsMu.Unlock()
}

func (e *Engine) sweeper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-t.C:
		}
		now := time.Now().Unix()
		e.sweepFlows(now)
		e.natMu.Lock()
		for k, n := range e.nat {
			if now-n.at > 120 {
				delete(e.nat, k)
			}
		}
		e.natMu.Unlock()
		dnsSweep()
	}
}

// nameOrAddr is "name (address)" when the name is known, for the debug log.
func (e *Engine) nameOrAddr(a netip.AddrPort) string {
	if n := e.nameOf(a.Addr()); n != "" {
		return safeHost(n) + " (" + a.String() + ")"
	}
	return a.String()
}

// ipv6For tells whether an app's traffic can use IPv6: through the tunnel if the server has it,
// outside the tunnel if the real network has it.
func (e *Engine) ipv6For(uid int) bool {
	if !e.v6 {
		return false
	}
	if e.wg != nil && !viaTunnel(uid) {
		return opts.Load().NetIPv6
	}
	return true
}
