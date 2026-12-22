package engine

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

// HTTPS filtering: for browsers only, and only once the user installed Aspida's certificate.
// The browser's encrypted connection ends at Aspida, which opens its own to the real server
// (checking that server's certificate as a browser would), removes ad requests and hides ad
// boxes and pop-ups in pages. Sites on the exclusion list (banks, government) and every site
// whose server can't be checked the normal way pass through untouched.

type httpsConfig struct {
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	leafKey *ecdsa.PrivateKey
	roots   *x509.CertPool
	exclude map[string]bool

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

var httpsCfg atomic.Pointer[httpsConfig]

// filterPort is the port of filtered connections (HTTPS; tests use another).
var filterPort uint16 = 443

// Sites never filtered: banks, payments, government. The user can add more.
var defaultHTTPSExclusions = []string{
	"paypal.com", "paypal.me", "stripe.com", "revolut.com", "wise.com", "klarna.com", "viva.com", "vivawallet.com",
	"nbg.gr", "ibank.nbg.gr", "eurobank.gr", "ebanking.eurobank.gr", "piraeusbank.gr", "winbank.gr",
	"alpha.gr", "alphabank.gr", "myalpha.gr", "atticabank.gr", "optimabank.gr", "pancreta.gr", "cbchania.gr",
	"gov.gr", "gsis.gr", "aade.gr", "efka.gov.gr", "taxisnet.gr", "mitos.gov.gr", "e-ktimatologio.gr",
	"bank", "visa.com", "mastercard.com", "americanexpress.com", "n26.com", "bunq.com",
	"accounts.google.com", "play.google.com", "android.clients.google.com", "update.googleapis.com",
	"login.microsoftonline.com", "login.live.com", "appleid.apple.com", "icloud.com",
	"bitwarden.com", "1password.com", "lastpass.com", "proton.me", "protonmail.com",
}

// NewCA makes a new certificate authority for HTTPS filtering: {"cert":PEM,"key":PEM}.
func NewCA() (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	id := make([]byte, 3)
	rand.Read(id)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: fmt.Sprintf("Aspida HTTPS filter %X", id), Organization: []string{"Aspida"}},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	out, _ := json.Marshal(map[string]string{
		"cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"key":  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})),
	})
	return string(out), nil
}

// SetHTTPS gives the engine the certificate authority, the trusted roots of the phone (PEM
// list) and the sites never filtered: {"cert","key","roots":[…],"exclude":[…]}. Empty cert: off.
func SetHTTPS(js string) error {
	var in struct {
		Cert    string   `json:"cert"`
		Key     string   `json:"key"`
		Roots   []string `json:"roots"`
		Exclude []string `json:"exclude"`
	}
	if err := json.Unmarshal([]byte(js), &in); err != nil {
		return err
	}
	ex := map[string]bool{}
	for _, d := range append(defaultHTTPSExclusions, in.Exclude...) {
		if d = cleanDomain(d); d != "" {
			ex[d] = true
		}
	}
	siteExclude.Store(&ex)
	resetTrust()
	if in.Cert == "" {
		httpsCfg.Store(nil)
		return nil
	}
	cb, _ := pem.Decode([]byte(in.Cert))
	kb, _ := pem.Decode([]byte(in.Key))
	if cb == nil || kb == nil {
		return errors.New("bad certificate or key")
	}
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	c := &httpsConfig{caCert: ca, caKey: key, leafKey: leafKey, exclude: ex, leaves: map[string]*tls.Certificate{}}
	pool := x509.NewCertPool()
	for _, r := range in.Roots {
		pool.AppendCertsFromPEM([]byte(r))
	}
	if len(in.Roots) == 0 {
		if sys, err := x509.SystemCertPool(); err == nil {
			pool = sys
		}
	}
	c.roots = pool
	httpsCfg.Store(c)
	return nil
}

// Browser services that never carry ads: passed straight through (Firefox's account service
// tries a fast reconnect that filtering can't take). Never cloudflare-ech.com: it is the cover
// name of encrypted hellos (ECH) to Cloudflare sites, and filtering it is what makes Firefox
// fall back to a plain hello for the real site.
var noAdHosts = map[string]bool{"accounts.firefox.com": true, "services.mozilla.com": true}

func (c *httpsConfig) excluded(host string) bool {
	for d := strings.ToLower(host); d != ""; {
		if c.exclude[d] || noAdHosts[d] {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return false
		}
		d = d[i+1:]
	}
	return false
}

// leaf returns a certificate for one site, signed by Aspida's authority.
func (c *httpsConfig) leaf(name string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l := c.leaves[name]; l != nil && time.Until(l.Leaf.NotAfter) > 24*time.Hour {
		return l, nil
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, &c.leafKey.PublicKey, c.caKey)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	l := &tls.Certificate{Certificate: [][]byte{der, c.caCert.Raw}, PrivateKey: c.leafKey, Leaf: leaf}
	if len(c.leaves) > 2000 {
		c.leaves = map[string]*tls.Certificate{}
	}
	c.leaves[name] = l
	return l, nil
}

// ---- which connections ----

// Browsers that rejected Aspida's certificate (Firefox before its setting is on, for example):
// their connections pass through for a while, so pages keep working. One site rejecting it
// (an app part with its own trusted list) only lets that site through; the whole browser only
// when it rejects several sites and accepted none lately.
var (
	untrustedMu sync.Mutex
	untrusted   = map[int]time.Time{}
	rejects     = map[int][]time.Time{}
	hostRejects = map[string]int{}
	hostPass    = map[string]time.Time{}
	trustedAt   = map[int]time.Time{}
)

const untrustedFor = 10 * time.Minute

func browserTrusts(uid int) bool {
	untrustedMu.Lock()
	defer untrustedMu.Unlock()
	t, ok := untrusted[uid%100000]
	return !ok || time.Since(t) > untrustedFor
}

func hostTrusted(uid int, host string) bool {
	untrustedMu.Lock()
	defer untrustedMu.Unlock()
	t, ok := hostPass[strconv.Itoa(uid%100000)+" "+host]
	return !ok || time.Since(t) > 30*time.Minute
}

func noteTrusted(uid int) {
	untrustedMu.Lock()
	trustedAt[uid%100000] = time.Now()
	delete(untrusted, uid%100000)
	untrustedMu.Unlock()
}

// eof: the browser just closed the connection, which it also does when it no longer needs one
// (it opened two and used the other). That only counts while the browser hasn't accepted the
// certificate lately; a real refusal (a TLS alert) always counts.
// testNoRejects: browser tests here can't trust the certificate up front; never pause filtering.
var testNoRejects bool

func noteReject(uid int, host string, eof bool) {
	if testNoRejects {
		return
	}
	uid %= 100000
	untrustedMu.Lock()
	defer untrustedMu.Unlock()
	now := time.Now()
	if t, ok := trustedAt[uid]; eof && ok && now.Sub(t) < 10*time.Minute {
		return
	}
	hk := strconv.Itoa(uid) + " " + host
	hostRejects[hk]++
	if hostRejects[hk] >= 2 {
		hostPass[hk] = now
		delete(hostRejects, hk)
	}
	if t, ok := trustedAt[uid]; ok && now.Sub(t) < 10*time.Minute {
		return // the browser accepts the certificate: only this site is a problem
	}
	var recent []time.Time
	for _, t := range rejects[uid] {
		if now.Sub(t) < 2*time.Minute {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	rejects[uid] = recent
	if len(recent) >= 2 {
		untrusted[uid] = now
		delete(rejects, uid)
		diag.problem("HTTPS filtering: app %d doesn't trust Aspida's certificate; filtering paused for it", uid)
	}
}

// resetTrust forgets earlier rejections (the user changed a setting, or tapped Try again).
func resetTrust() {
	untrustedMu.Lock()
	untrusted = map[int]time.Time{}
	rejects = map[int][]time.Time{}
	hostRejects = map[string]int{}
	hostPass = map[string]time.Time{}
	untrustedMu.Unlock()
}

// HTTPSStatus reports which browsers rejected the certificate: {"untrusted":[uid,…]}.
func HTTPSStatus() string {
	untrustedMu.Lock()
	var u []int
	for uid, t := range untrusted {
		if time.Since(t) < untrustedFor {
			u = append(u, uid)
		}
	}
	untrustedMu.Unlock()
	b, _ := json.Marshal(map[string]any{"untrusted": u, "ready": httpsCfg.Load() != nil, "pageRules": pageFilter.Load() != nil})
	return string(b)
}

// filtersHTTPS tells whether an app's HTTPS is filtered.
// blockedByName tells whether ad blocking is on and a list blocks this server by name.
func blockedByName(name string) bool {
	o := opts.Load()
	return o != nil && o.AdBlock && (blocklist.Load().Blocked(name) || appList.Load().Blocked(name))
}

// browserHandles tells whether a server a list blocks by name should still be reached by this
// browser, through Aspida's HTTPS filter: the page rules have exceptions or stand-ins for it
// (e.g. a video player's ad system that some sites need, as uBlock does). Other apps, and
// browsers Aspida doesn't filter, still have it blocked by name.
func browserHandles(uid int, name string) bool {
	return filtersHTTPS(uid) && pageFilter.Load().HandlesServer(name)
}

func filtersHTTPS(uid int) bool {
	o := opts.Load()
	if o == nil || !o.HTTPS || !o.AdBlock || httpsCfg.Load() == nil {
		return false
	}
	for _, b := range o.Browsers {
		if b == uid%100000 {
			return browserTrusts(uid % 100000)
		}
	}
	return false
}

// ---- one connection ----

// readClientHello reads (without using up) the browser's first TLS record.
func readClientHello(br *bufio.Reader) ([]byte, error) {
	h, err := br.Peek(5)
	if err != nil {
		return nil, err
	}
	if h[0] != 22 {
		return nil, errors.New("not TLS")
	}
	n := int(binary.BigEndian.Uint16(h[3:5]))
	if n > 16384+2048 {
		return nil, errors.New("record too big")
	}
	return br.Peek(5 + n)
}

// alpnOf returns the protocols a ClientHello offers.
func alpnOf(hello []byte) []string {
	b := hello
	if len(b) < 5+4+34 {
		return nil
	}
	b = b[5+4+34:]
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return nil
	}
	b = b[1+int(b[0]):]
	if len(b) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil
	}
	b = b[2+n:]
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return nil
	}
	b = b[1+int(b[0]):]
	if len(b) < 2 {
		return nil
	}
	b = b[2:]
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil
		}
		ext := b[4 : 4+l]
		b = b[4+l:]
		if typ != 16 || len(ext) < 2 {
			continue
		}
		var out []string
		for list := ext[2:]; len(list) > 0; {
			pl := int(list[0])
			if len(list) < 1+pl {
				break
			}
			out = append(out, string(list[1:1+pl]))
			list = list[1+pl:]
		}
		return out
	}
	return nil
}

// bufConn is a connection whose first bytes were already read into a bufio.Reader.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type dialFunc func(ctx context.Context) (net.Conn, error)

// testEmptyBlocked: tests only, blocked requests get the old empty answer.
var testEmptyBlocked bool

// testDial replaces direct connections in browser tests (nil in the app).
var testDial func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)

// handleHTTPS takes over one browser connection to port 443.
func (e *Engine) handleHTTPS(in net.Conn, dst netip.AddrPort, uid int, tunnel bool, f *flow) {
	started := time.Now()
	keep := false
	defer func() {
		if !keep {
			in.Close()
		}
	}()
	cfg := httpsCfg.Load()
	dial := func(ctx context.Context) (net.Conn, error) {
		if tunnel && e.wg != nil {
			return e.dialTunnel(ctx, dst)
		}
		if testDial != nil {
			return testDial(ctx, dst)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dst.String())
	}
	br := bufio.NewReaderSize(in, 20*1024)
	in.SetReadDeadline(time.Now().Add(20 * time.Second))
	// An ad server: the app was already told to stop, so don't wait for the rest of its hello.
	helloDone := make(chan struct{})
	if f != nil {
		go func() {
			t := time.NewTicker(200 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-helloDone:
					return
				case <-t.C:
					if f.refused.Load() {
						in.SetReadDeadline(time.Now())
						return
					}
				}
			}
		}()
	}
	hello, err := readClientHello(br)
	close(helloDone)
	in.SetReadDeadline(time.Time{})
	if f != nil && f.refused.Load() {
		diag.step("ad_server_stopped")
		return
	}
	client := &bufConn{in, br}
	sni := ""
	if err == nil {
		sni = parseSNI(hello)
	}
	switch {
	case err != nil:
		diag.step("pass_no_tls_hello")
		diag.stepError("hello", "", err)
		host, sent := "", int64(-1)
		if f != nil {
			sent = f.appData.Load()
			host, _ = f.appSNI.Load().(string)
		}
		diag.conn(uid, host, fmt.Sprintf("no hello: got %d bytes, app sent %d, %s, %s", br.Buffered(), sent, time.Since(started).Round(100*time.Millisecond), shortErr(err)))
	case sni == "":
		diag.step("pass_no_server_name")
	case cfg == nil:
		diag.step("pass_not_ready")
	case cfg.excluded(sni):
		diag.step("pass_never_filtered_site")
	case !hostTrusted(uid, sni):
		diag.step("pass_site_rejected_before")
	}
	if o := opts.Load(); o != nil && o.BlockDoH && isIPName(sni) && dohAddr(dst.Addr()) {
		// Encrypted DNS straight to a DNS server's address: not let through unfiltered.
		diag.step("doh_by_address_stopped")
		return
	}
	if err != nil || sni == "" || cfg == nil || cfg.excluded(sni) || !hostTrusted(uid, sni) {
		if sni != "" && blockedByName(sni) {
			// A list blocks this server by name: it reached Aspida only to be filtered (see
			// browserHandles), so it is not let through unfiltered.
			diag.step("ad_server_stopped")
			return
		}
		passThrough(client, dial)
		return
	}
	if isDoHServer(sni) && answersDoH(uid) && e.serveDoH(client, sni, uid, cfg, hello) {
		return
	}
	protos := []string{}
	for _, p := range alpnOf(hello) {
		if p == "h2" || p == "http/1.1" {
			protos = append(protos, p)
		}
	}
	// The real server first: if it can't be checked like a browser would, let the browser talk
	// to it directly and decide itself. A server a list blocks by name is only reached if a
	// request to it is allowed (an exception): no connection to it before that.
	var up *tls.Conn
	nameBlocked := blockedByName(sni)
	pkey := parkKey(uid, sni, protos, dst, tunnel)
	if !nameBlocked {
		if up = takeParked(pkey); up != nil {
			diag.step("server_connection_reused")
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			up, err = upstreamTLS(ctx, dial, sni, protos, cfg)
			cancel()
		}
	}
	if err != nil {
		diag.problem("HTTPS filtering: %s not filtered (%v)", safeHost(sni), shortErr(err))
		diag.step("pass_server_check_failed")
		diag.conn(uid, sni, "server check failed: "+shortErr(err))
		diag.stepError("server", sni, err)
		passThrough(client, dial)
		return
	}
	proto := ""
	if up != nil {
		proto = up.ConnectionState().NegotiatedProtocol
	} else {
		for _, p := range protos {
			if p == "h2" {
				proto = "h2"
			}
		}
	}
	leaf, err := cfg.leaf(sni)
	if err != nil {
		if up != nil {
			up.Close()
		}
		return
	}
	next := []string{"http/1.1"}
	if proto == "h2" {
		next = []string{"h2"}
	}
	tc := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   next,
		MinVersion:   tls.VersionTLS12,
	})
	tc.SetDeadline(time.Now().Add(20 * time.Second))
	if err := tc.Handshake(); err != nil {
		if up != nil {
			if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "connection reset") {
				// The browser didn't need this connection (it used another one): keep the
				// server's side a few seconds for its next connection to the same site.
				park(pkey, up)
			} else {
				up.Close()
			}
		}
		diag.stepError("browser", sni, err)
		if eof := errors.Is(err, io.EOF); strings.Contains(err.Error(), "remote error") || eof {
			if eof {
				diag.step("browser_closed_during_handshake")
				why := closeReason(uid, sni, time.Since(started))
				diag.step("browser_closed_" + why.step)
				diag.conn(uid, sni, "browser closed the connection during the handshake: "+why.text)
			} else {
				diag.step("browser_rejected_certificate")
				diag.conn(uid, sni, "browser refused: "+shortErr(err))
			}
			noteReject(uid, sni, eof)
		} else {
			diag.step("browser_handshake_failed")
			diag.conn(uid, sni, "handshake failed: "+shortErr(err))
		}
		return
	}
	tc.SetDeadline(time.Time{})
	noteHandshake(uid, sni)
	noteTrusted(uid)
	diag.step("filtered")
	if up != nil {
		if proto == "" {
			proto = "http/1.1"
		}
		diag.conn(uid, sni, "filtered ("+proto+")")
	} else {
		diag.conn(uid, sni, "filtered (blocked server: only exceptions and stand-ins)")
	}
	diag.httpsFiltered.Add(1)
	keep = serveFiltered(tc, up, sni, uid, dial, cfg, protos)
}

// Handshakes that went through, by app and site: to tell why a browser dropped another one.
var (
	handshakeMu sync.Mutex
	handshakeAt = map[string]time.Time{}
)

func noteHandshake(uid int, sni string) {
	handshakeMu.Lock()
	defer handshakeMu.Unlock()
	if len(handshakeAt) > 2000 {
		handshakeAt = map[string]time.Time{}
	}
	handshakeAt[strconv.Itoa(uid)+" "+sni] = time.Now()
}

type closeWhy struct{ step, text string }

// closeReason says why a browser closed a connection before its handshake was done.
func closeReason(uid int, sni string, waited time.Duration) closeWhy {
	handshakeMu.Lock()
	t, ok := handshakeAt[strconv.Itoa(uid)+" "+sni]
	handshakeMu.Unlock()
	w := waited.Round(100 * time.Millisecond)
	switch {
	case ok && time.Since(t) <= waited+time.Second:
		return closeWhy{"used_other_connection", "the browser used another connection to this site that was ready first (normal, nothing lost)"}
	case waited >= 8*time.Second:
		return closeWhy{"gave_up_waiting", fmt.Sprintf("the browser stopped waiting after %s (the site or the network was slow)", w)}
	default:
		return closeWhy{"not_needed", fmt.Sprintf("the browser didn't need it after all (closed after %s, e.g. an opened-ahead connection or a page that was left)", w)}
	}
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func passThrough(client net.Conn, dial dialFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := dial(ctx)
	cancel()
	if err != nil {
		return
	}
	relayTCP(client, out)
}

// upstreamTLS opens the connection to the real server and checks its certificate with the
// phone's trusted authorities (fetching a missing intermediate certificate like browsers do).
func upstreamTLS(ctx context.Context, dial dialFunc, sni string, protos []string, cfg *httpsConfig) (*tls.Conn, error) {
	raw, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(&peekConn{Conn: raw}, &tls.Config{
		ServerName:         sni,
		NextProtos:         protos,
		InsecureSkipVerify: true, // checked below, with missing intermediates fetched
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyServer(cs, sni, cfg.roots)
		},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
}

var (
	aiaMu    sync.Mutex
	aiaCache = map[string]*x509.Certificate{}
)

func verifyServer(cs tls.ConnectionState, name string, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no certificate")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter}
	_, err := leaf.Verify(opts)
	if err == nil {
		return nil
	}
	var ua x509.UnknownAuthorityError
	if !errors.As(err, &ua) {
		return err
	}
	// A server that doesn't send its intermediate certificate: fetch it (AIA), as browsers do.
	last := cs.PeerCertificates[len(cs.PeerCertificates)-1]
	for i := 0; i < 2 && len(last.IssuingCertificateURL) > 0; i++ {
		c := fetchIssuer(last.IssuingCertificateURL[0])
		if c == nil {
			break
		}
		inter.AddCert(c)
		if _, err2 := leaf.Verify(opts); err2 == nil {
			return nil
		}
		last = c
	}
	return err
}

func fetchIssuer(url string) *x509.Certificate {
	if !strings.HasPrefix(url, "http://") {
		return nil
	}
	aiaMu.Lock()
	c, ok := aiaCache[url]
	aiaMu.Unlock()
	if ok {
		return c
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil
	}
	if p, _ := pem.Decode(b); p != nil {
		b = p.Bytes
	}
	c, err = x509.ParseCertificate(b)
	if err != nil {
		return nil
	}
	aiaMu.Lock()
	aiaCache[url] = c
	aiaMu.Unlock()
	return c
}

// oneConn is a listener that hands out a single connection.
type oneConn struct {
	c    net.Conn
	done chan struct{}
	once sync.Once
	used atomic.Bool
	// hijacked: a WebSocket took the connection over; its handler closes it when done.
	hijacked atomic.Bool
}

func (l *oneConn) Accept() (net.Conn, error) {
	if !l.used.Swap(true) {
		return l.c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConn) state(c net.Conn, s http.ConnState) {
	if s == http.StateHijacked {
		l.hijacked.Store(true)
	}
	if s == http.StateClosed || s == http.StateHijacked {
		l.Close()
	}
}

func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

// serveFiltered reads the browser's requests on tc and passes them to the real server,
// stopping ads and changing pages on the way.
func serveFiltered(tc *tls.Conn, up *tls.Conn, sni string, uid int, dial dialFunc, cfg *httpsConfig, protos []string) (hijacked bool) {
	var first atomic.Pointer[tls.Conn]
	h2 := false
	if up != nil {
		first.Store(up)
		h2 = up.ConnectionState().NegotiatedProtocol == "h2"
	} else {
		for _, p := range protos {
			h2 = h2 || p == "h2"
		}
	}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if c := first.Swap(nil); c != nil {
				return c, nil
			}
			return upstreamTLS(ctx, dial, sni, protos, cfg)
		},
		ForceAttemptHTTP2:   h2,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
	defer tr.CloseIdleConnections()
	defer func() {
		if c := first.Swap(nil); c != nil {
			c.Close()
		}
	}()
	ip := ""
	if up != nil {
		ip = remoteIP(up)
	}
	h := &pageProxy{sni: sni, uid: uid, tr: tr, ip: ip}
	h.rp = &httputil.ReverseProxy{
		Rewrite:        h.rewrite,
		Transport:      tr,
		FlushInterval:  -1,
		ModifyResponse: h.modify,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				diag.step("request_failed")
				diag.conn(uid, r.Host, "request "+safePath(r.URL.Path)+" failed: "+shortErr(err))
				w.WriteHeader(http.StatusBadGateway)
			}
		},
		ErrorLog: nullLogger,
	}
	l := &oneConn{c: tc, done: make(chan struct{})}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          nullLogger,
		ConnState:         l.state,
	}
	_ = srv.Serve(l)
	if l.hijacked.Load() {
		return true
	}
	tc.Close()
	return false
}

type pageProxy struct {
	plain bool   // HTTP (port 80): one connection can be for several sites
	ip    string // the server's address
	sni   string
	uid   int
	tr    *http.Transport
	rp    *httputil.ReverseProxy
}

// requestType tells what a request is for, from the headers browsers send (Sec-Fetch-Dest).
func requestType(r *http.Request) int {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "document":
		return tDocument
	case "iframe", "frame", "fencedframe":
		return tFrame
	case "script", "worker", "sharedworker", "serviceworker", "audioworklet", "paintworklet":
		return tScript
	case "style":
		return tStyle
	case "image":
		return tImage
	case "font":
		return tFont
	case "audio", "video", "track":
		return tMedia
	case "object", "embed":
		return tObject
	case "empty":
		if r.Header.Get("Upgrade") != "" {
			return tWebsocket
		}
		return tXHR
	case "":
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			return tDocument
		}
		return tOther
	}
	return tOther
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func sameSite(a, b string) bool {
	return registrable(a) == registrable(b)
}

func registrable(h string) string {
	if d, err := publicsuffixEffective(h); err == nil {
		return d
	}
	return h
}

func (h *pageProxy) describe(r *http.Request) *Request {
	host := hostOnly(r.Host)
	scheme := "https://"
	if h.plain {
		scheme = "http://"
	}
	q := &Request{URL: scheme + host + r.URL.RequestURI(), Host: host, Type: requestType(r), Method: r.Method, IP: h.ip, Header: r.Header.Get,
		ServerBlocked: blockedByName(host)}
	page := ""
	if ref, err := urlHost(r.Header.Get("Referer")); err == nil {
		page = ref
	} else if o, err := urlHost(r.Header.Get("Origin")); err == nil {
		page = o
	}
	if q.Type == tDocument || page == "" {
		page = host
	}
	q.PageHost = page
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site":
		q.ThirdParty = true
	case "same-site", "same-origin", "none":
		q.ThirdParty = false
	default:
		q.ThirdParty = !sameSite(host, page)
	}
	return q
}

// popupOf describes a page that another site sent the browser to (a pop-up or pop-under
// tab, or a link), for $popup rules: the opener is the site in Referer. A page the user opened
// (typed, bookmark) or a page of the same site is never a pop-up.
func popupOf(r *http.Request, q *Request) *Request {
	if q.Type != tDocument {
		return nil
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if site == "none" || site == "same-origin" || site == "" && r.Header.Get("Referer") == "" {
		return nil
	}
	opener, _ := urlHost(r.Header.Get("Referer"))
	p := &Request{URL: q.URL, Host: q.Host, Type: tPopup, PageHost: opener}
	p.ThirdParty = site == "cross-site" || opener != "" && !sameSite(q.Host, opener)
	return p
}

func urlHost(u string) (string, error) {
	i := strings.Index(u, "://")
	if i < 0 {
		return "", errors.New("no host")
	}
	u = u[i+3:]
	if j := strings.IndexAny(u, "/?#"); j >= 0 {
		u = u[:j]
	}
	if u == "" {
		return "", errors.New("no host")
	}
	return hostOnly(u), nil
}

var transparentGIF, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

// hidePath: the page script asks Aspida here (on the page's own site; the request never leaves
// the phone) for the hiding rules of class and id names that appeared after the page loaded.
const hidePath = "/__aspida-hide__"

func safeShort(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// frameBlocked tells whether a frame's page would be blocked: its server blocked by name (and
// not one the page rules handle), or a page rule for frames.
func frameBlocked(pf *PageFilter, u, page string) bool {
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return false
	}
	h, err := urlHost(u)
	if err != nil || h == "" {
		return false
	}
	byName := blockedByName(h)
	if byName && !pf.HandlesServer(h) {
		return true
	}
	return pf.Blocked(&Request{URL: u, Host: h, Type: tFrame, ThirdParty: !sameSite(h, page), PageHost: page, ServerBlocked: byName})
}

func (h *pageProxy) serveHide(w http.ResponseWriter, r *http.Request, host string) {
	var words []string
	for _, x := range strings.Split(r.URL.Query().Get("w"), " ") {
		if x != "" && len(x) <= 80 && len(words) < 500 {
			words = append(words, x)
		}
	}
	css := ""
	if pf := pageFilter.Load(); pf != nil {
		css = pf.GenericForWords(host, words)
		// Frames (ads) Aspida blocks: hidden, as uBlock does, instead of showing the browser's
		// "Unable to connect" page in an empty box. "f" holds "number address" lines.
		var b strings.Builder
		for _, line := range strings.Split(r.URL.Query().Get("f"), "\n") {
			n, u, ok := strings.Cut(strings.TrimSpace(line), " ")
			if !ok || len(n) > 6 || strings.Trim(n, "0123456789") != "" || b.Len() > 20000 {
				continue
			}
			fh, _ := urlHost(u)
			if fh == "" {
				// (for the debug log: frames with no address of their own, e.g. filled by a script)
				diag.step("frame_without_address")
				diag.conn(h.uid, host, "frame on the page with no address ("+safeShort(u)+")")
				continue
			}
			blocked := frameBlocked(pf, u, host)
			what := "left (not blocked)"
			if blocked {
				what = "hidden (blocked)"
			}
			diag.conn(h.uid, host, "frame from "+safeHost(fh)+": "+what)
			if blocked {
				diag.step("blocked_frame_hidden")
				fmt.Fprintf(&b, "iframe[data-aspida-f=\"%s\"],frame[data-aspida-f=\"%s\"]{display:none!important}\n", n, n)
			}
		}
		css += b.String()
	}
	diag.step("hiding_rules_for_new_boxes")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(css)))
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, css)
}

func (h *pageProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	if !h.plain && host != h.sni {
		// A connection is for one site: the browser opens another for this one.
		diag.step("other_site_on_connection")
		w.WriteHeader(http.StatusMisdirectedRequest)
		return
	}
	if r.Method == http.MethodConnect {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == hidePath {
		h.serveHide(w, r, host)
		return
	}
	q := h.describe(r)
	cloaked := q.Type != tDocument && cloakedTracker(host) != ""
	if cloaked {
		diag.step("cname_tracker_blocked")
	}
	if pf := pageFilter.Load(); pf != nil && !(h.plain && siteExcluded(host)) && (cloaked || pf.Blocked(q) || pf.Blocked(popupOf(r, q))) {
		path := r.URL.Path
		if len(path) > 90 {
			path = path[:90]
		}
		port := 443
		if h.plain {
			port = 80
		}
		Log.add(Event{UID: h.uid, Kind: "page", Host: host, Path: path, Port: port, Act: ActPage})
		if q.Type != tDocument {
			if si, ok := pf.StandIn(q); ok {
				// The lists' stand-in file: the page gets something harmless that works.
				diag.step("stand_in_served")
				hd := w.Header()
				hd.Set("Content-Type", si.ctype)
				hd.Set("Content-Length", strconv.Itoa(len(si.body)))
				hd.Set("Cache-Control", "no-store")
				if o := r.Header.Get("Origin"); o != "" {
					hd.Set("Access-Control-Allow-Origin", o)
					hd.Set("Access-Control-Allow-Credentials", "true")
				}
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					w.Write(si.body)
				}
				return
			}
		}
		if q.Type&(tScript|tStyle) != 0 && !testEmptyBlocked {
			// A script or style sheet fails with an error status: the page sees "failed to
			// load", as with uBlock, and the connection (shared with the page's other files)
			// stays untouched.
			diag.step("blocked_as_error_status")
			w.Header().Set("Content-Length", "0")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if q.Type&(tDocument|tImage|tFrame) == 0 && !testEmptyBlocked {
			// Like uBlock (and like a server blocked by name): the request fails. An empty
			// answer would look like a success to the page (the lists expect a blocked script
			// to fail, and give a stand-in where a page needs one).
			diag.step("blocked_as_network_error")
			panic(http.ErrAbortHandler)
		}
		switch q.Type {
		case tDocument:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, blockedPage, htmlEscape(host))
		case tImage:
			w.Header().Set("Content-Type", "image/gif")
			w.Header().Set("Content-Length", strconv.Itoa(len(transparentGIF)))
			w.Write(transparentGIF)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	if pf := pageFilter.Load(); pf != nil && pf.mods != nil && !(h.plain && siteExcluded(host)) {
		// Redirect pages: straight to where they lead (urlskip).
		if q.Type == tDocument || q.Type == tFrame {
			if rs := pf.Mods(q, "urlskip"); len(rs) > 0 {
				if to := URLSkip(q.URL, rs[0].mod.value); to != "" && to != q.URL {
					diag.step("url_skipped")
					http.Redirect(w, r, to, http.StatusFound)
					return
				}
			}
		}
		// Tracking parameters out (removeparam), addresses changed (uritransform).
		to := q.URL
		if rs := pf.Mods(q, "removeparam"); len(rs) > 0 {
			to = RemoveParams(to, rs)
		}
		if rs := pf.Mods(q, "uritransform"); len(rs) > 0 {
			to = TransformURL(to, rs)
		}
		if to != q.URL {
			if q.Type == tDocument && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				diag.step("address_cleaned")
				http.Redirect(w, r, to, http.StatusFound)
				return
			}
			if u, err := url.Parse(to); err == nil && strings.EqualFold(u.Host, r.Host) {
				r.URL.Path, r.URL.RawPath, r.URL.RawQuery = u.Path, u.RawPath, u.RawQuery
			}
		}
	}
	h.rp.ServeHTTP(w, r)
}

const blockedPage = `<!doctype html><meta name="viewport" content="width=device-width"><title>Blocked</title>
<body style="font-family:sans-serif;background:#0f1520;color:#e6e9ef;display:flex;align-items:center;justify-content:center;height:90vh;margin:0">
<div style="text-align:center;padding:24px"><div style="font-size:48px">🛡</div><h2>Aspida blocked this page</h2><p style="color:#9aa4b2">%s is on an ad or tracker list.</p></div>
<script>if (window.opener || history.length <= 1 && document.referrer) { try { window.close() } catch (e) {} }</script></body>`

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func isPage(r *http.Request) bool {
	t := requestType(r)
	return t == tDocument || t == tFrame
}

// offlineCopy tells if a request may be a site's offline helper (service worker) fetching
// a page to keep and show later. Such a copy reaches the browser without passing Aspida
// again, so it needs the page scripts and hiding rules now. Whether the answer really is
// a whole page is checked on the answer (looksLikePage).
func offlineCopy(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Dest") != "empty" || r.Header.Get("Upgrade") != "" ||
		r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.Header.Get("X-Requested-With") != "" {
		return false
	}
	a := r.Header.Get("Accept")
	return strings.Contains(a, "text/html") || strings.TrimSpace(a) == "*/*" || a == ""
}

// looksLikePage tells if HTML is a whole page, not a piece put into a page.
func looksLikePage(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.TrimLeft(b, " \t\r\n")
	for bytes.HasPrefix(b, []byte("<!--")) {
		i := bytes.Index(b, []byte("-->"))
		if i < 0 {
			return false
		}
		b = bytes.TrimLeft(b[i+3:], " \t\r\n")
	}
	if len(b) > 20 {
		b = b[:20]
	}
	l := bytes.ToLower(b)
	return bytes.HasPrefix(l, []byte("<!doctype html")) || bytes.HasPrefix(l, []byte("<html"))
}

func (h *pageProxy) rewrite(pr *httputil.ProxyRequest) {
	if h.plain {
		pr.Out.URL.Scheme = "http"
		pr.Out.URL.Host = pr.In.Host
	} else {
		pr.Out.URL.Scheme = "https"
		pr.Out.URL.Host = h.sni
	}
	pr.Out.Host = pr.In.Host
	if pf := pageFilter.Load(); pf != nil && pf.mods != nil && len(pf.Mods(h.describe(pr.In), "replace")) > 0 {
		// Text Aspida changes comes back plain or gzip, so it can read it.
		pr.Out.Header.Set("Accept-Encoding", "gzip")
	}
	if isPage(pr.In) || offlineCopy(pr.In) {
		// Pages come back plain or gzip, so Aspida can read them.
		pr.Out.Header.Set("Accept-Encoding", "gzip")
	}
}

const maxPage = 6 << 20

// modify adds the hiding style sheet to pages.
func (h *pageProxy) modify(resp *http.Response) error {
	if err := h.modifyAny(resp); err != nil || resp.StatusCode == http.StatusNoContent {
		return err
	}
	offline := !isPage(resp.Request) && offlineCopy(resp.Request)
	if !isPage(resp.Request) && !offline || resp.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return nil
	}
	pf := pageFilter.Load()
	host := hostOnly(resp.Request.Host)
	if pf == nil || (h.plain && siteExcluded(host)) {
		return nil
	}
	enc := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if enc != "" && enc != "gzip" && enc != "identity" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	if err != nil {
		return err
	}
	if len(raw) > maxPage {
		// Too big to change: pass it on as it is.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		return nil
	}
	resp.Body.Close()
	body := raw
	if enc == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(zr, 4*maxPage))
		}
		if err != nil {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		resp.Header.Del("Content-Encoding")
	}
	if offline {
		if !looksLikePage(body) {
			resp.Body = io.NopCloser(bytes.NewReader(body))
			resp.ContentLength = int64(len(body))
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
			return nil
		}
		diag.step("offline_copy_filtered")
	}
	// HTML filtering: elements taken out of the page.
	removed, scripts := 0, 0
	if rules := pf.htmlRulesFor(host); len(rules) > 0 {
		body, removed = filterHTML(body, rules)
		if removed > 0 {
			diag.step("html_elements_removed")
		}
	}
	siteCSS, genericCSS := pf.CSSParts(host, pageWords(body))
	css := siteCSS + genericCSS
	// Page scripts first, so they run before the page's own scripts.
	calls := pf.Scripts(host)
	if calls != "" {
		scripts = strings.Count(calls, "],[") + 1
	}
	if pop := pf.PopupScript(host); pop != "" {
		if calls == "" {
			calls = "[" + pop + "]"
		} else {
			calls = calls[:len(calls)-1] + "," + pop + "]"
		}
	}
	generic := genericCSS != "" || pf.GenericAllowed(host)
	if generic {
		// The rules for every site go on a moment after the page starts (see CSSParts); then
		// boxes the page adds later are checked too.
		if calls == "" {
			calls = `[["aspida-generic"]]`
		} else {
			calls = calls[:len(calls)-1] + `,["aspida-generic"]]`
		}
	}
	if calls != "" {
		js, hash := pageScript(calls)
		allowScriptHash(resp.Header, hash)
		body = injectStyle(body, "<script id=\"aspida-js\">"+js+"</script>")
	}
	if css != "" || generic {
		nonce := randomNonce()
		allowStyleNonce(resp.Header, nonce)
		if generic {
			body = injectStyle(body, "<style nonce=\""+nonce+"\" id=\"aspida-g\" media=\"not all\">"+genericCSS+"</style>")
		}
		if siteCSS != "" {
			body = injectStyle(body, "<style nonce=\""+nonce+"\" id=\"aspida\">"+siteCSS+"</style>")
		}
	}
	kind := "page"
	if offline {
		kind = "page kept by the site for later"
	}
	diag.conn(h.uid, host, fmt.Sprintf(kind+" %s: %d hiding rules, %d page scripts, %d elements removed",
		safePath(resp.Request.URL.Path), strings.Count(css, "\n"), scripts, removed))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func randomNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

// injectStyle puts the style sheet at the start of the page's head.
func injectStyle(body []byte, tag string) []byte {
	lower := bytes.ToLower(body[:min(len(body), 256*1024)])
	at := -1
	for _, t := range []string{"<head", "<html"} {
		if i := bytes.Index(lower, []byte(t)); i >= 0 {
			if j := bytes.IndexByte(lower[i:], '>'); j >= 0 {
				at = i + j + 1
				break
			}
		}
	}
	if at < 0 {
		// No head or html tag: after a doctype, or at the very start.
		at = 0
		if bytes.HasPrefix(bytes.TrimSpace(lower), []byte("<!doctype")) {
			if j := bytes.IndexByte(lower, '>'); j >= 0 {
				at = j + 1
			}
		}
	}
	out := make([]byte, 0, len(body)+len(tag))
	out = append(out, body[:at]...)
	out = append(out, tag...)
	return append(out, body[at:]...)
}

// allowStyleNonce lets Aspida's style sheet pass the page's Content-Security-Policy: the nonce
// is added where inline styles aren't already allowed.
func allowStyleNonce(h http.Header, nonce string) {
	vals := h.Values("Content-Security-Policy")
	if len(vals) == 0 {
		return
	}
	h.Del("Content-Security-Policy")
	for _, v := range vals {
		h.Add("Content-Security-Policy", addNonce(v, nonce))
	}
}

// allowScriptHash lets Aspida's page script pass the page's Content-Security-Policy.
func allowScriptHash(h http.Header, hash string) {
	vals := h.Values("Content-Security-Policy")
	if len(vals) == 0 {
		return
	}
	h.Del("Content-Security-Policy")
	for _, v := range vals {
		h.Add("Content-Security-Policy", addSource(v, "script", " '"+hash+"'"))
	}
}

func addNonce(policy, nonce string) string {
	return addSource(policy, "style", " 'nonce-"+nonce+"'")
}

// addSource adds a nonce or hash for an inline style or script where the policy would block it.
func addSource(policy, kind, tok string) string {
	dirs := strings.Split(policy, ";")
	find := func(name string) int {
		for i, d := range dirs {
			f := strings.Fields(d)
			if len(f) > 0 && strings.EqualFold(f[0], name) {
				return i
			}
		}
		return -1
	}
	needs := func(d string) bool {
		l := strings.ToLower(d)
		hasInline := strings.Contains(l, "'unsafe-inline'")
		hasNonceOrHash := strings.Contains(l, "'nonce-") || strings.Contains(l, "'sha256-") || strings.Contains(l, "'sha384-") || strings.Contains(l, "'sha512-")
		// With a nonce or hash, 'unsafe-inline' is ignored, so a nonce is needed then too.
		return !hasInline || hasNonceOrHash
	}
	for _, name := range []string{kind + "-src-elem", kind + "-src"} {
		if i := find(name); i >= 0 {
			if needs(dirs[i]) {
				dirs[i] += tok
			}
			if name == kind+"-src-elem" {
				return strings.Join(dirs, ";")
			}
			return strings.Join(dirs, ";")
		}
	}
	if i := find("default-src"); i >= 0 && needs(dirs[i]) {
		f := strings.Fields(dirs[i])
		dirs = append(dirs, " "+kind+"-src-elem "+strings.Join(f[1:], " ")+tok)
	}
	return strings.Join(dirs, ";")
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

var nullLogger = log.New(discard{}, "", 0)

func publicsuffixEffective(h string) (string, error) { return publicsuffix.EffectiveTLDPlusOne(h) }

// Servers of encrypted DNS (DNS over HTTPS) that browsers and apps use to get around the
// phone's DNS. Blocked when "block other DNS" is on, so every lookup is filtered.
var dohServers = map[string]bool{
	"dns.google": true, "dns.google.com": true, "8888.google": true, "dns64.dns.google": true,
	"cloudflare-dns.com": true, "mozilla.cloudflare-dns.com": true, "chrome.cloudflare-dns.com": true,
	"one.one.one.one": true, "1dot1dot1dot1.cloudflare-dns.com": true, "security.cloudflare-dns.com": true,
	"family.cloudflare-dns.com": true, "dns.cloudflare.com": true,
	"dns.quad9.net": true, "dns9.quad9.net": true, "dns10.quad9.net": true, "dns11.quad9.net": true, "dns12.quad9.net": true,
	"doh.opendns.com": true, "doh.familyshield.opendns.com": true, "doh.umbrella.com": true,
	"dns.nextdns.io": true, "firefox.dns.nextdns.io": true, "chromium.dns.nextdns.io": true,
	"doh.cleanbrowsing.org": true, "dns.adguard.com": true, "dns.adguard-dns.com": true,
	"unfiltered.adguard-dns.com": true, "family.adguard-dns.com": true, "dns-unfiltered.adguard.com": true,
	"doh.mullvad.net": true, "dns.mullvad.net": true, "adblock.dns.mullvad.net": true, "base.dns.mullvad.net": true,
	"doh.dns.sb": true, "dns.alidns.com": true, "doh.pub": true, "dns.twnic.tw": true,
	"private.canadianshield.cira.ca": true, "ordns.he.net": true, "dns0.eu": true, "zero.dns0.eu": true,
	"open.dns0.eu": true, "kids.dns0.eu": true, "doh.libredns.gr": true, "dns.digitale-gesellschaft.ch": true,
	"dns.switch.ch": true, "doh.xfinity.com": true, "dns.controld.com": true, "freedns.controld.com": true,
	"doh.ffmuc.net": true, "dnsforge.de": true, "dns.njal.la": true,
}

// Public encrypted-DNS servers' own addresses (apps can use them with no name at all).
var dohAddrs = map[netip.Addr]bool{}

func init() {
	for _, a := range []string{
		"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
		"9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
		"208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
		"185.228.168.168", "185.228.169.168", "76.76.2.0", "76.76.10.0", "194.242.2.2", "194.242.2.3",
		"2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001",
		"2620:fe::fe", "2620:fe::9", "2620:119:35::35", "2620:119:53::53", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
	} {
		dohAddrs[netip.MustParseAddr(a)] = true
	}
}

func dohAddr(a netip.Addr) bool { return dohAddrs[a.Unmap()] }

// isIPName tells whether a TLS server name is really an address (or missing).
func isIPName(sni string) bool {
	if sni == "" {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(sni, "[]"))
	return err == nil
}

func isDoHServer(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if dohServers[name] {
		return true
	}
	return strings.HasSuffix(name, ".dns.nextdns.io") || strings.HasSuffix(name, ".cloudflare-gateway.com") ||
		strings.HasSuffix(name, ".dns.controld.com")
}

// modifyAny applies the rules that change any response: header= (block), csp= and
// permissions= (pages), replace= (text).
func (h *pageProxy) modifyAny(resp *http.Response) error {
	pf := pageFilter.Load()
	if pf == nil || pf.mods == nil || h.plain && siteExcluded(hostOnly(resp.Request.Host)) {
		return nil
	}
	q := h.describe(resp.Request)
	if rs := pf.Mods(q, "header"); len(rs) > 0 && HeaderBlocks(resp.Header, rs) {
		diag.step("blocked_by_header")
		resp.Body.Close()
		if q.Type == tDocument {
			page := fmt.Sprintf(blockedPage, htmlEscape(q.Host))
			resp.StatusCode = http.StatusOK
			resp.Header = http.Header{"Content-Type": {"text/html; charset=utf-8"}}
			resp.Body = io.NopCloser(strings.NewReader(page))
			resp.ContentLength = int64(len(page))
			return nil
		}
		resp.StatusCode = http.StatusNoContent
		resp.Header = http.Header{}
		resp.Body = io.NopCloser(strings.NewReader(""))
		resp.ContentLength = 0
		return nil
	}
	if q.Type == tDocument || q.Type == tFrame {
		for _, r := range pf.Mods(q, "csp") {
			if r.mod.value != "" {
				resp.Header.Add("Content-Security-Policy", r.mod.value)
			}
		}
		for _, r := range pf.Mods(q, "permissions") {
			if r.mod.value != "" {
				resp.Header.Add("Permissions-Policy", strings.ReplaceAll(r.mod.value, "|", ", "))
			}
		}
	}
	rs := pf.Mods(q, "replace")
	if len(rs) == 0 || resp.StatusCode != http.StatusOK {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "text") && !strings.Contains(ct, "json") && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "xml") && !strings.Contains(ct, "mpegurl") {
		return nil
	}
	enc := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if enc != "" && enc != "gzip" && enc != "identity" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if len(raw) > maxPage {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}
	body := raw
	if enc == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(zr, 4*maxPage))
		}
		if err != nil {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		resp.Header.Del("Content-Encoding")
	}
	out := []byte(ReplaceText(string(body), rs))
	if !bytes.Equal(out, body) {
		diag.step("response_text_changed")
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	return nil
}

func remoteIP(c net.Conn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok && a != nil {
		return a.IP.String()
	}
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	return ""
}
