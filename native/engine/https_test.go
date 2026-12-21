package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testSite is an HTTPS server with its own certificate authority (like a real site).
type testSite struct {
	caPEM string
	cert  tls.Certificate
}

func newTestSite(t *testing.T, names ...string) *testSite {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, lt, ca, &key.PublicKey, caKey)
	return &testSite{
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		cert:  tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}
}

const testPage = `<!doctype html><html><head><title>t</title></head><body>
<div class="ad-box">AD</div><div class="sponsor">S</div><p>text</p><script>if (adblock) wall();</script></body></html>`

func (s *testSite) serve(t *testing.T, l net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'")
		io.WriteString(w, testPage)
	})
	mux.HandleFunc("/frag", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<div class="ad-box">piece</div>`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok %s", r.URL.Path)
	})
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{s.cert}, NextProtos: []string{"h2", "http/1.1"}}}
	go srv.Serve(tls.NewListener(l, srv.TLSConfig))
	t.Cleanup(func() { srv.Close() })
}

// browser makes an HTTP client on the test phone that trusts the given authorities.
func browser(ph *phone, addr netip.AddrPort, name string, rootsPEM ...string) *http.Client {
	pool := x509.NewCertPool()
	for _, r := range rootsPEM {
		pool.AppendCertsFromPEM([]byte(r))
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := ph.net.DialContext(ctx, "tcp", addr.String())
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, &tls.Config{ServerName: name, RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}})
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		},
	}}
}

func get(t *testing.T, c *http.Client, url, dest string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if dest != "" {
		req.Header.Set("Sec-Fetch-Dest", dest)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func setupHTTPSFilter(t *testing.T, site *testSite, uid int, extra string) string {
	caJS, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	var ca struct{ Cert, Key string }
	json.Unmarshal([]byte(caJS), &ca)
	cfg, _ := json.Marshal(map[string]any{"cert": ca.Cert, "key": ca.Key, "roots": []string{site.caPEM}})
	if err := SetHTTPS(string(cfg)); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(t.TempDir(), "list.txt")
	os.WriteFile(list, []byte("||site.test/ads/*\n##.ad-box\nsite.test##.sponsor\n||adhost.test^\n"+
		"site.test#%#//scriptlet('set-cookie', 'consent', 'false')\nsite.test$$script[tag-content=\"adblock\"]\n"), 0o644)
	if _, err := LoadBlocklist(fmt.Sprintf(`{"files":[%q],"pages":true}`, list)); err != nil {
		t.Fatal(err)
	}
	SetOptions(fmt.Sprintf(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"https":true,"browsers":[%d]%s}`, uid, extra))
	t.Cleanup(func() {
		SetHTTPS(`{}`)
		pageFilter.Store(nil)
		untrustedMu.Lock()
		untrusted = map[int]time.Time{}
		rejects = map[int][]time.Time{}
		untrustedMu.Unlock()
	})
	return ca.Cert
}

func checkFiltering(t *testing.T, c *http.Client, base string) {
	t.Helper()
	resp, body := get(t, c, base+"/page", "document")
	if resp.ProtoMajor != 2 {
		t.Errorf("not HTTP/2: %s", resp.Proto)
	}
	if !strings.Contains(body, ".ad-box{display:none!important}") || !strings.Contains(body, ".sponsor{") || !strings.Contains(body, "<p>text</p>") {
		t.Fatalf("page not changed:\n%s", body)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "'nonce-") || !strings.Contains(body, `<style nonce="`) {
		t.Fatalf("CSP: %s", csp)
	}
	// Page script allowed by its hash; the anti-adblock script removed from the page.
	if !strings.Contains(body, `<script id="aspida-js">`) || !strings.Contains(csp, "script-src-elem 'self' 'sha256-") || strings.Contains(body, "wall()") {
		t.Fatalf("page script / HTML filtering: csp %q\n%s", csp, body)
	}
	// A blocked script fails to load (an error status, so the page's other files on the
	// same connection are not disturbed), as with uBlock.
	if resp, _ := get(t, c, base+"/ads/x.js", "script"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ad script: %d (want 403)", resp.StatusCode)
	}
	if resp, body = get(t, c, base+"/ok.js", "script"); resp.StatusCode != 200 || body != "ok /ok.js" {
		t.Fatalf("normal script: %d %q", resp.StatusCode, body)
	}
	// A page the site's offline helper (service worker) fetches to show later gets the same
	// changes; a piece of HTML for a page does not.
	if _, body := get(t, c, base+"/page", "empty"); !strings.Contains(body, `<script id="aspida-js">`) || !strings.Contains(body, ".ad-box{") {
		t.Fatalf("offline copy not filtered:\n%s", body)
	}
	if _, body := get(t, c, base+"/frag", "empty"); body != `<div class="ad-box">piece</div>` {
		t.Fatalf("piece of HTML changed: %q", body)
	}
	if !strings.Contains(Events(0), `"k":"page","h":"site.test"`) {
		t.Fatalf("not logged: %s", Events(0))
	}
}

func TestHTTPSFilterDirect(t *testing.T) {
	resetState(10300)
	ip := hostIP(t)
	l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(l.Addr().String())
	old := filterPort
	filterPort = addr.Port()
	defer func() { filterPort = old }()
	site := newTestSite(t, "site.test", "bank.test")
	site.serve(t, l)
	ph := newPhone(t, "10.111.222.1")
	if err := Start(ph.fd, 1400, "", false); err != nil {
		t.Fatal(err)
	}
	aspidaCA := setupHTTPSFilter(t, site, 10300, "")

	base := "https://site.test:" + fmt.Sprint(addr.Port())
	checkFiltering(t, browser(ph, addr, "site.test", aspidaCA), base)

	// Browsers' own encrypted DNS is stopped, and filtered browsers get no HTTPS records (ECH).
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"https":true,"browsers":[10300],"blockDoh":true}`)
	uc, err := ph.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(VirtualDNS, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	ask := func(name string, qt uint16) []byte {
		uc.Write(dnsQueryMsg(9, name, qt))
		uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1500)
		n, err := uc.Read(buf)
		if err != nil {
			t.Fatalf("dns %s: %v", name, err)
		}
		return buf[:n]
	}
	// Apps without HTTPS filtering can't use their own DNS server.
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"https":true,"browsers":[],"blockDoh":true}`)
	if _, addrs := dnsAnswers(ask("mozilla.cloudflare-dns.com", dnsTypeA)); len(addrs) != 1 || !addrs[0].IsUnspecified() {
		t.Fatalf("DoH server not blocked: %v", addrs)
	}
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"log":true,"https":true,"browsers":[10300],"blockDoh":true}`)

	// A filtered browser's own encrypted DNS is answered by Aspida, with blocking.
	doh := browser(ph, addr, "mozilla.cloudflare-dns.com", aspidaCA)
	askDoH := func(name string, qt uint16) []byte {
		resp, err := doh.Post("https://mozilla.cloudflare-dns.com/dns-query", "application/dns-message", bytes.NewReader(dnsQueryMsg(7, name, qt)))
		if err != nil {
			t.Fatalf("DoH %s: %v", name, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/dns-message" {
			t.Fatalf("DoH %s: %d %q", name, resp.StatusCode, b)
		}
		return b
	}
	if _, addrs := dnsAnswers(askDoH("adhost.test", dnsTypeA)); len(addrs) != 1 || !addrs[0].IsUnspecified() {
		t.Fatalf("ad name not blocked over DoH: %v", addrs)
	}
	if r := askDoH("site.test", dnsTypeHTTPS); r[3]&0x0f != 0 || r[7] != 0 {
		t.Fatalf("HTTPS record answered over DoH: %x", r)
	}
	if r := askDoH(firefoxCanary, dnsTypeA); r[3]&0x0f != 3 {
		t.Fatalf("canary over DoH: %x", r)
	}
	if !strings.Contains(Diagnostics(), "DNS answered by Aspida") {
		t.Fatal("DoH not answered by Aspida")
	}
	if r := ask("site.test", dnsTypeHTTPS); r[3]&0x0f != 0 || r[7] != 0 {
		t.Fatalf("HTTPS record answered: %x", r)
	}

	// Excluded sites aren't touched: the browser sees the site's own certificate.
	SetHTTPS(strings.Replace(mustCfg(t, aspidaCA, site), `"exclude":null`, `"exclude":["bank.test"]`, 1))
	if _, body := get(t, browser(ph, addr, "bank.test", site.caPEM), "https://bank.test:"+fmt.Sprint(addr.Port())+"/page", "document"); strings.Contains(body, "aspida") {
		t.Fatal("excluded site was changed")
	}

	// A browser that doesn't trust Aspida's certificate: after two failures it is left alone.
	untrusting := browser(ph, addr, "site.test", site.caPEM)
	failures := 0
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest("GET", base+"/page", nil)
		if resp, err := untrusting.Do(req); err != nil {
			failures++
			untrusting.CloseIdleConnections()
			time.Sleep(50 * time.Millisecond)
		} else {
			resp.Body.Close()
			break
		}
	}
	// (The second rejection may still be noticed only after the next connection started.)
	if failures < 2 || failures > 3 {
		t.Fatalf("browser without the certificate: %d failures before passing through", failures)
	}
}

// mustCfg rebuilds the SetHTTPS JSON (with the same authority) for a change of exclusions.
func mustCfg(t *testing.T, caCert string, site *testSite) string {
	c := httpsCfg.Load()
	key, _ := x509.MarshalECPrivateKey(c.caKey)
	b, _ := json.Marshal(map[string]any{"cert": caCert, "key": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})),
		"roots": []string{site.caPEM}, "exclude": nil})
	return string(b)
}

func TestNoAdHostsPass(t *testing.T) {
	c := &httpsConfig{exclude: map[string]bool{}}
	if c.excluded("cloudflare-ech.com") {
		t.Fatal("cloudflare-ech.com must be filtered (ECH fallback)")
	}
	for _, h := range []string{"api.accounts.firefox.com", "sync-1-us-west1-g.sync.services.mozilla.com"} {
		if !c.excluded(h) {
			t.Error(h)
		}
	}
	if c.excluded("www.mozilla.org") || c.excluded("example.com") {
		t.Fatal("too wide")
	}
}

func TestProblemsCounted(t *testing.T) {
	d := &diagStats{}
	for i := 0; i < 5; i++ {
		d.problem("site %s not filtered", "a.example")
	}
	d.problem("other")
	l := d.problemLines()
	if len(l) != 2 || !strings.Contains(l[0], "a.example not filtered (5 times)") {
		t.Fatal(l)
	}
}
