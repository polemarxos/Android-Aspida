package engine

// HTTP filtering: browsers' plain web pages (port 80) go through the same page rules as
// HTTPS filtering. No certificate is needed.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// httpPort is the port of plain web pages (tests use another).
var httpPort uint16 = 80

// Sites never filtered (also for HTTP, which works without the certificate).
var siteExclude atomic.Pointer[map[string]bool]

func siteExcluded(host string) bool {
	ex := siteExclude.Load()
	if ex == nil {
		for _, d := range defaultHTTPSExclusions {
			if host == d || strings.HasSuffix(host, "."+d) {
				return true
			}
		}
		return false
	}
	for d := strings.ToLower(host); d != ""; {
		if (*ex)[d] {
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

// filtersHTTP tells whether an app's plain web pages are filtered.
func filtersHTTP(uid int) bool {
	o := opts.Load()
	if o == nil || !o.HTTP || !o.AdBlock || pageFilter.Load() == nil {
		return false
	}
	for _, b := range o.Browsers {
		if b == uid%100000 {
			return true
		}
	}
	return false
}

// handleHTTP takes over one browser connection to port 80.
func (e *Engine) handleHTTP(in net.Conn, dst netip.AddrPort, uid int, tunnel bool) {
	dial := func(ctx context.Context) (net.Conn, error) {
		if tunnel && e.wg != nil {
			return e.dialTunnel(ctx, dst)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dst.String())
	}
	tr := &http.Transport{
		// Every request goes to the server the browser connected to.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx)
		},
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		Proxy:               nil,
	}
	defer tr.CloseIdleConnections()
	h := &pageProxy{plain: true, uid: uid, tr: tr}
	h.rp = &httputil.ReverseProxy{
		Rewrite:        h.rewrite,
		Transport:      tr,
		FlushInterval:  -1,
		ModifyResponse: h.modify,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				w.WriteHeader(http.StatusBadGateway)
			}
		},
		ErrorLog: nullLogger,
	}
	l := &oneConn{c: in, done: make(chan struct{})}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          nullLogger,
		ConnState:         l.state,
	}
	diag.httpFiltered.Add(1)
	diag.step("http_filtered")
	_ = srv.Serve(l)
	if !l.hijacked.Load() {
		in.Close()
	}
}
