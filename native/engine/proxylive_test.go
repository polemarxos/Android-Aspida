package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A local proxy that filters like Aspida does on the phone, for browser checks of real sites:
// ASPIDA_LIVE=1 ASPIDA_LISTS=dir ASPIDA_NAMES=a.txt,b.txt (prints the port, runs ASPIDA_LIVE_SECS).
func TestLiveProxy(t *testing.T) {
	if os.Getenv("ASPIDA_LIVE") == "" {
		t.Skip()
	}
	caJS, _ := NewCA()
	var ca struct{ Cert, Key string }
	json.Unmarshal([]byte(caJS), &ca)
	var roots []string
	for _, f := range []string{"/etc/ssl/certs/ca-certificates.crt", os.Getenv("HOME") + "/.ccr/ca-bundle.crt"} {
		if b, err := os.ReadFile(f); err == nil {
			roots = append(roots, string(b))
		}
	}
	cfg, _ := json.Marshal(map[string]any{"cert": ca.Cert, "key": ca.Key, "roots": roots})
	if err := SetHTTPS(string(cfg)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(os.Getenv("ASPIDA_LIVE_OUT"), "ca.pem"), []byte(ca.Cert), 0o644)
	var files []string
	for _, n := range strings.Split(os.Getenv("ASPIDA_NAMES"), ",") {
		files = append(files, filepath.Join(os.Getenv("ASPIDA_LISTS"), n))
	}
	var appFiles []string
	if a := os.Getenv("ASPIDA_APPFILES"); a != "" {
		appFiles = strings.Split(a, ",")
	}
	js, _ := json.Marshal(map[string]any{"files": files, "appFiles": appFiles, "pages": true})
	if _, err := LoadBlocklist(string(js)); err != nil {
		t.Fatal(err)
	}
	const uid = 10388
	SetOptions(fmt.Sprintf(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"https":true,"blockDoh":true,"browsers":[%d]}`, uid))

	// Fake addresses stand for names; real connections go through the session's proxy.
	var mu sync.Mutex
	names := map[netip.Addr]string{}
	next := uint32(0x0a640001)
	upstream := os.Getenv("HTTPS_PROXY")
	upstream = strings.TrimPrefix(strings.TrimPrefix(upstream, "http://"), "https://")
	testDial = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		host := names[dst.Addr()]
		mu.Unlock()
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", upstream)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(c, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, dst.Port(), host, dst.Port())
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 200 {
			c.Close()
			return nil, fmt.Errorf("proxy: %v %v", err, resp)
		}
		return c, nil
	}
	testNoRejects = true
	testEmptyBlocked = os.Getenv("ASPIDA_LIVE_EMPTY") != ""
	defer func() { testDial = nil; testNoRejects = false }()
	e := &Engine{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("PROXY", ln.Addr().String())
	blocked := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					c.Close()
					return
				}
				host, port, _ := net.SplitHostPort(req.Host)
				// What DNS / server-name blocking does on the phone.
				if blockedFor(uid, host) && !pageFilter.Load().HandlesServer(host) {
					mu.Lock()
					blocked++
					mu.Unlock()
					fmt.Println("BLOCKED", host)
					c.Close()
					return
				}
				fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n")
				if port != "443" {
					c.Close()
					return
				}
				mu.Lock()
				a := netip.AddrFrom4([4]byte{byte(next >> 24), byte(next >> 16), byte(next >> 8), byte(next)})
				next++
				names[a] = host
				mu.Unlock()
				e.handleHTTPS(&bufConn{c, br}, netip.AddrPortFrom(a, 443), uid, false, nil)
			}(c)
		}
	}()
	secs := 120
	fmt.Sscan(os.Getenv("ASPIDA_LIVE_SECS"), &secs)
	time.Sleep(time.Duration(secs) * time.Second)
	ln.Close()
	fmt.Println(Diagnostics())
}
