package engine

// Guard DNS for browsers that use their own encrypted DNS (Firefox's "Increased" or "Max"
// protection, Chrome's secure DNS): browsers that trust Aspida's certificate have their DNS
// over HTTPS answered by Aspida itself, with the same blocking as every other lookup. So the
// browser keeps its setting and still gets checked answers.

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// answersDoH tells whether Aspida answers this app's encrypted DNS itself.
func answersDoH(uid int) bool {
	o := opts.Load()
	return o != nil && o.BlockDoH && filtersHTTPS(uid)
}

// serveDoH answers a browser's DNS over HTTPS on a connection to its DNS server.
func (e *Engine) serveDoH(client net.Conn, sni string, uid int, cfg *httpsConfig, hello []byte) bool {
	leaf, err := cfg.leaf(sni)
	if err != nil {
		return false
	}
	protos := []string{}
	for _, p := range alpnOf(hello) {
		if p == "h2" || p == "http/1.1" {
			protos = append(protos, p)
		}
	}
	tc := tls.Server(client, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: protos, MinVersion: tls.VersionTLS12})
	tc.SetDeadline(time.Now().Add(20 * time.Second))
	if err := tc.Handshake(); err != nil {
		diag.conn(uid, sni, "DNS: browser refused: "+shortErr(err))
		if eof := errors.Is(err, io.EOF); strings.Contains(err.Error(), "remote error") || eof {
			noteReject(uid, sni, eof)
		}
		tc.Close()
		return true
	}
	tc.SetDeadline(time.Time{})
	noteTrusted(uid)
	diag.step("dns_answered_by_aspida")
	diag.conn(uid, sni, "DNS answered by Aspida")
	l := &oneConn{c: tc, done: make(chan struct{})}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.dohRequest(w, r, uid) }),
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          nullLogger,
		ConnState:         l.state,
	}
	_ = srv.Serve(l)
	tc.Close()
	return true
}

func (e *Engine) dohRequest(w http.ResponseWriter, r *http.Request, uid int) {
	if r.Header.Get("Sec-Fetch-Mode") != "" || r.Header.Get("Origin") != "" {
		// Asked by a web page, not by the browser's own resolver: a page (an ad script) using
		// encrypted DNS to get around the blocking. It fails, as with uBlock.
		diag.step("doh_from_page_stopped")
		panic(http.ErrAbortHandler)
	}
	var msg []byte
	switch r.Method {
	case http.MethodGet:
		s := r.URL.Query().Get("dns")
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		msg = b
	case http.MethodPost:
		b, err := io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil {
			return
		}
		msg = b
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(msg) < 12 {
		http.Error(w, "bad dns", http.StatusBadRequest)
		return
	}
	resp, err := e.answerDNS(uid, msg)
	if err != nil {
		http.Error(w, "dns failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "max-age=60")
	w.Write(resp)
}

// answerDNS answers one DNS query the way the virtual DNS server does.
func (e *Engine) answerDNS(uid int, msg []byte) ([]byte, error) {
	q, err := parseDNSQuery(msg)
	if err != nil {
		return e.askUpstream(msg)
	}
	name := strings.TrimSuffix(strings.ToLower(q.name), ".")
	switch {
	case name == firefoxCanary:
		return nxdomainResponse(msg, q), nil
	case q.qtype == dnsTypeAAAA && !e.ipv6For(uid):
		return noAnswerResponse(msg, q), nil
	case q.qtype == dnsTypeHTTPS || q.qtype == dnsTypeSVCB:
		return noAnswerResponse(msg, q), nil
	}
	act := ActAllowed
	o := opts.Load()
	if uid%100000 >= 10000 && fwBlocked(uid) {
		act = ActFirewall
	} else if o.AdBlock && blockedFor(uid, q.name) && !browserHandles(uid, q.name) {
		act = ActAd
	}
	Log.add(Event{UID: uid, Kind: "dns", Host: q.name, Act: act, QType: int(q.qtype)})
	if act != ActAllowed {
		return blockedDNSResponse(msg, q), nil
	}
	resp, err := e.askUpstream(msg)
	if err == nil {
		noteCNAMEs(q.name, resp)
		if n, addrs := dnsAnswers(resp); n != "" {
			for _, a := range addrs {
				e.rememberName(a, n)
			}
		}
	}
	return resp, err
}

// askUpstream asks the DNS server in use (over TCP, through the tunnel when there is one).
func (e *Engine) askUpstream(msg []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dst := netip.AddrPortFrom(upstreamDNS(), 53)
	var c net.Conn
	var err error
	if e.wg != nil && e.tnet.Load() != nil {
		c, err = e.dialTunnel(ctx, dst)
	} else {
		var d net.Dialer
		c, err = d.DialContext(ctx, "tcp", dst.String())
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf, uint16(len(msg)))
	copy(buf[2:], msg)
	if _, err := c.Write(buf); err != nil {
		return nil, err
	}
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
