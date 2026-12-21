package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPFilter(t *testing.T) {
	resetState(10301)
	ip := hostIP(t)
	l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(l.Addr().String())
	old := httpPort
	httpPort = addr.Port()
	defer func() { httpPort = old }()

	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, testPage)
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(rw, buf); err == nil {
			c.Write(buf)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "ok %s %s", r.Host, r.URL.Path) })
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	defer srv.Close()

	ph := newPhone(t, "10.111.222.1")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	SetHTTPS(`{"exclude":["mybank.test"]}`) // no certificate: HTTP filtering still works
	list := filepath.Join(t.TempDir(), "list.txt")
	os.WriteFile(list, []byte("||site.test/ads/*\n||mybank.test/ads/*\n##.ad-box\nsite.test##.sponsor\n"), 0o644)
	if _, err := LoadBlocklist(fmt.Sprintf(`{"files":[%q],"pages":true}`, list)); err != nil {
		t.Fatal(err)
	}
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"http":true,"browsers":[10301]}`)
	t.Cleanup(func() { SetHTTPS(`{}`); siteExclude.Store(nil); pageFilter.Store(nil) })

	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return ph.net.DialContext(ctx, "tcp", addr.String())
		},
	}}
	base := "http://site.test"
	_, body := get(t, c, base+"/page", "document")
	if !strings.Contains(body, ".ad-box{display:none!important}") || !strings.Contains(body, ".sponsor{") || !strings.Contains(body, "<p>text</p>") {
		t.Fatalf("page not changed:\n%s", body)
	}
	// A blocked script fails to load (an error status, so the page's other files on the
	// same connection are not disturbed), as with uBlock.
	if resp, _ := get(t, c, base+"/ads/x.js", "script"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ad script: %d (want 403)", resp.StatusCode)
	}
	if resp, body := get(t, c, base+"/ok.js", "script"); resp.StatusCode != 200 || body != "ok site.test /ok.js" {
		t.Fatalf("normal script: %d %q", resp.StatusCode, body)
	}
	// Another site on the same connection is filtered by its own name.
	if resp, body := get(t, c, "http://other.test/x", "script"); resp.StatusCode != 200 || body != "ok other.test /x" {
		t.Fatalf("other site: %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(Events(0), `"k":"page","h":"site.test"`) {
		t.Fatalf("not logged: %s", Events(0))
	}
	// Sites never filtered stay untouched.
	if resp, _ := get(t, c, "http://mybank.test/ads/x.js", "script"); resp.StatusCode != 200 {
		t.Fatalf("excluded site filtered: %d", resp.StatusCode)
	}

	// WebSockets keep working.
	conn, err := ph.net.DialContext(context.Background(), "tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	time.Sleep(200 * time.Millisecond)
	io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("websocket echo: %q %v", buf, err)
	}

	// Off: the browser talks to the site directly.
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"http":false,"browsers":[10301]}`)
	c.CloseIdleConnections()
	if _, body := get(t, c, base+"/page", "document"); strings.Contains(body, "aspida") {
		t.Fatal("filtered while off")
	}
}
