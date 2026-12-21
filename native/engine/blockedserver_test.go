package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A server a list blocks by name, with stand-ins and an exception for one site: a filtered
// browser gets the stand-in, the allowed file, and nothing else; the real server is only
// contacted for the allowed file.
func TestBlockedServerStandIns(t *testing.T) {
	resetState(10310)
	ip := hostIP(t)
	l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(l.Addr().String())
	old := filterPort
	filterPort = addr.Port()
	defer func() { filterPort = old }()
	site := newTestSite(t, "site.test", "adhost.test")
	var adConns atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "real %s", r.URL.Path) })
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{site.cert}, NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if h.ServerName == "adhost.test" {
				adConns.Add(1)
			}
			return nil, nil
		},
	}}
	go srv.Serve(tls.NewListener(l, srv.TLSConfig))
	defer srv.Close()
	ph := newPhone(t, "10.111.222.3")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	aspidaCA := setupHTTPSFilter(t, site, 10310, "")
	list := filepath.Join(t.TempDir(), "list2.txt")
	os.WriteFile(list, []byte("||adhost.test^\n||adhost.test/sdk/ima3.js$script,redirect=google-ima.js,domain=site.test\n"+
		"@@||adhost.test/player/ok.js$script,domain=site.test\n"), 0o644)
	if _, err := LoadBlocklist(fmt.Sprintf(`{"files":[%q],"pages":true}`, list)); err != nil {
		t.Fatal(err)
	}
	if !browserHandles(10310, "adhost.test") {
		t.Fatal("filtered browser should reach adhost.test through Aspida")
	}
	if browserHandles(10399, "adhost.test") {
		t.Fatal("other apps must keep adhost.test blocked by name")
	}
	c := browser(ph, addr, "adhost.test", aspidaCA)
	base := "https://adhost.test:" + fmt.Sprint(addr.Port())
	do := func(path string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("Sec-Fetch-Dest", "script")
		req.Header.Set("Referer", "https://site.test/page")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	resp, body := do("/sdk/ima3.js")
	if resp.StatusCode != 200 || !strings.Contains(body, "google.ima") || resp.Header.Get("Content-Type") != "application/javascript" {
		t.Fatalf("stand-in: %d %q %.60q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	// Anything else on a server blocked by name fails, as the name block did: a script with
	// an error status, a data request with a network error.
	if resp, _ := do("/track.js"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("other script on a blocked server: %d (want 403)", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", base+"/collect", nil)
	req.Header.Set("Sec-Fetch-Dest", "empty")
	if r, err := c.Do(req); err == nil {
		r.Body.Close()
		t.Fatalf("data request to a blocked server: %d (want a network error)", r.StatusCode)
	}
	if n := adConns.Load(); n != 0 {
		t.Fatalf("the blocked server was contacted %d times before anything was allowed", n)
	}
	if resp, body = do("/player/ok.js"); resp.StatusCode != 200 || body != "real /player/ok.js" {
		t.Fatalf("allowed file: %d %q", resp.StatusCode, body)
	}
	if adConns.Load() == 0 {
		t.Fatal("allowed file didn't come from the real server")
	}
}

// dropAfterHello closes the connection right after the browser's first message (a browser
// dropping a connection it no longer needs).
type dropAfterHello struct{ net.Conn }

func (d dropAfterHello) Write(p []byte) (int, error) {
	n, err := d.Conn.Write(p)
	time.Sleep(50 * time.Millisecond)
	d.Conn.Close()
	return n, err
}

func TestConnectionReuse(t *testing.T) {
	resetState(10320)
	ip := hostIP(t)
	l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(l.Addr().String())
	old := filterPort
	filterPort = addr.Port()
	defer func() { filterPort = old }()
	site := newTestSite(t, "site.test")
	var conns atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "real %s %s", r.URL.Path, r.Proto) })
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{site.cert}, NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { conns.Add(1); return nil, nil },
	}}
	go srv.Serve(tls.NewListener(l, srv.TLSConfig))
	defer srv.Close()
	ph := newPhone(t, "10.111.222.4")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	aspidaCA := setupHTTPSFilter(t, site, 10320, "")
	base := "https://site.test:" + fmt.Sprint(addr.Port())
	// First a normal page, so the browser counts as trusting Aspida.
	c := browser(ph, addr, "site.test", aspidaCA)
	if resp, _ := get(t, c, base+"/a", "document"); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	c.CloseIdleConnections()
	before := conns.Load()
	// A connection the browser drops during the handshake.
	raw, err := ph.net.DialContext(context.Background(), "tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	tls.Client(dropAfterHello{raw}, &tls.Config{ServerName: "site.test", NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true}).Handshake()
	for i := 0; i < 100 && !strings.Contains(Diagnostics(), "server_connection_kept"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if conns.Load() != before+1 {
		t.Fatalf("server connections after the dropped one: %d (want %d)", conns.Load(), before+1)
	}
	// The next connection to the same site uses it: no new server connection.
	time.Sleep(300 * time.Millisecond) // the server's first message is waiting meanwhile
	c2 := browser(ph, addr, "site.test", aspidaCA)
	resp, body := get(t, c2, base+"/b", "script")
	if resp.StatusCode != 200 || body != "real /b HTTP/2.0" {
		t.Fatalf("over the kept connection: %d %q", resp.StatusCode, body)
	}
	if conns.Load() != before+1 {
		t.Fatalf("a new server connection was made instead of the kept one\n%s", Diagnostics())
	}
	if !strings.Contains(Diagnostics(), "server_connection_reused") {
		t.Fatal("reuse not counted")
	}
	// A kept connection the server closed meanwhile is not used.
	raw, _ = ph.net.DialContext(context.Background(), "tcp", addr.String())
	tls.Client(dropAfterHello{raw}, &tls.Config{ServerName: "site.test", NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true}).Handshake()
	time.Sleep(200 * time.Millisecond)
	srv.SetKeepAlivesEnabled(false)
	parkMu.Lock()
	for _, list := range parkM {
		for _, p := range list {
			p.c.NetConn().(*peekConn).Conn.Close() // as if the server had closed it
		}
	}
	parkMu.Unlock()
	c3 := browser(ph, addr, "site.test", aspidaCA)
	if resp, body = get(t, c3, base+"/c", "script"); resp.StatusCode != 200 || body != "real /c HTTP/2.0" {
		t.Fatalf("after a closed kept connection: %d %q", resp.StatusCode, body)
	}
}

func TestSecureDNSTricksRefused(t *testing.T) {
	resetState(10330)
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"blockDoh":true}`)
	ph := newPhone(t, "10.111.222.5")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	refused := func(addr string, tlsName *string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, err := ph.net.DialContext(ctx, "tcp", addr)
		if err != nil {
			return // refused at once (DNS over TLS)
		}
		defer c.Close()
		if tlsName == nil {
			t.Fatalf("%s: connection allowed", addr)
		}
		tc := tls.Client(c, &tls.Config{ServerName: *tlsName, InsecureSkipVerify: true})
		tc.SetDeadline(time.Now().Add(3 * time.Second))
		err = tc.Handshake()
		if err == nil || !strings.Contains(err.Error(), "reset") && !errors.Is(err, io.EOF) {
			t.Fatalf("%s (name %q): not refused: %v", addr, *tlsName, err)
		}
	}
	empty, ip, name := "", "8.8.8.8", "dns.google"
	refused("1.1.1.1:853", nil)
	refused("8.8.8.8:443", &empty)
	refused("8.8.8.8:443", &ip)
	refused("8.8.8.8:443", &name)
	if !dohAddr(netip.MustParseAddr("2606:4700:4700::1111")) || dohAddr(netip.MustParseAddr("142.250.1.1")) {
		t.Fatal("dohAddr")
	}
}

func TestQUICProbeRefused(t *testing.T) {
	resetState(10340)
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"blockDoh":true}`)
	// A real UDP server standing in for the ad server: it must never get the probe.
	ip := hostIP(t)
	srv, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 443)))
	if err != nil {
		t.Skip("port 443 needs root:", err)
	}
	defer srv.Close()
	var got atomic.Int32
	go func() {
		b := make([]byte, 2000)
		for {
			if _, _, err := srv.ReadFrom(b); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	ph := newPhone(t, "10.111.222.6")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort(srv.LocalAddr().String())
	uc, err := ph.net.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	probe := make([]byte, 1200)
	probe[0] = 0xc0
	binary.BigEndian.PutUint32(probe[1:5], 0x1a2a3a4a)
	probe[5] = 8
	uc.Write(probe)
	time.Sleep(500 * time.Millisecond)
	if got.Load() != 0 {
		t.Fatal("the QUIC probe reached the server")
	}
	if !strings.Contains(Diagnostics(), `"other_version_refused": 1`) {
		t.Fatalf("not counted:\n%s", Diagnostics())
	}
	// The same probe with ad blocking off does get out (so the test can see a leak).
	SetOptions(`{"adblock":false,"sni":true,"dns":["127.0.0.1"],"log":true}`)
	uc2, err := ph.net.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer uc2.Close()
	uc2.Write(probe)
	for i := 0; i < 50 && got.Load() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if got.Load() == 0 {
		t.Fatal("test can't see QUIC getting out")
	}
}
