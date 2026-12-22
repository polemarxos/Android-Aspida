package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Diagnostics for the "Debug log" in Settings → About: timings and counters that show where
// a slow or failing connection gets stuck. Only numbers and recent problems are kept, in memory.

type timing struct {
	n, sum, max, slow atomic.Int64 // milliseconds; slow = over the limit
	limit             int64
}

func (t *timing) add(ms int64) {
	t.n.Add(1)
	t.sum.Add(ms)
	for {
		m := t.max.Load()
		if ms <= m || t.max.CompareAndSwap(m, ms) {
			break
		}
	}
	if ms > t.limit {
		t.slow.Add(1)
	}
}

func (t *timing) report() map[string]int64 {
	n := t.n.Load()
	r := map[string]int64{"count": n, "max_ms": t.max.Load(), fmt.Sprintf("over_%dms", t.limit): t.slow.Load()}
	if n > 0 {
		r["avg_ms"] = t.sum.Load() / n
	}
	return r
}

type diagStats struct {
	started time.Time

	pktsFromApps, pktsToApps atomic.Int64
	tunWriteErrors           atomic.Int64

	dnsForwarded, dnsAnswered, dnsLost atomic.Int64
	aaaaSkipped                        atomic.Int64
	dnsTime                            timing

	tcpDials, tcpDialFailed, udpDialFailed atomic.Int64
	tcpDialTime                            timing

	quicChecked, quicNamed, quicNoName, quicBlocked, quicForeign atomic.Int64
	quicHold                                                     timing

	v6Refused, unreachableSent, resetsSent atomic.Int64
	wgHandshakes, wgRetries                atomic.Int64
	mssClamped, wgSplitSends               atomic.Int64
	httpsFiltered                          atomic.Int64
	httpFiltered                           atomic.Int64

	errMu  sync.Mutex
	errors []problemLine // the last problems, newest last

	// Page filtering: how each browser connection ended up (to find where it stops).
	stepMu   sync.Mutex
	steps    map[string]int64
	stepApps map[int]int64 // connections handed to filtering, by app
	stepErr  string
	conns    []string // the last filtered browser connections and how each went
}

func (d *diagStats) conn(uid int, host, what string) {
	d.stepMu.Lock()
	d.conns = append(d.conns, time.Now().UTC().Format("15:04:05")+" "+strconv.Itoa(uid%100000)+" "+safeHost(host)+": "+what)
	if len(d.conns) > 40 {
		d.conns = d.conns[len(d.conns)-40:]
	}
	d.stepMu.Unlock()
}

func (d *diagStats) step(name string) {
	d.stepMu.Lock()
	if d.steps == nil {
		d.steps = map[string]int64{}
	}
	d.steps[name]++
	d.stepMu.Unlock()
}

func (d *diagStats) stepApp(uid int) {
	d.stepMu.Lock()
	if d.stepApps == nil {
		d.stepApps = map[int]int64{}
	}
	d.stepApps[uid%100000]++
	d.stepMu.Unlock()
}

func (d *diagStats) stepError(where, host string, err error) {
	d.stepMu.Lock()
	d.stepErr = time.Now().UTC().Format("15:04:05") + " " + where + " " + safeHost(host) + ": " + shortErr(err)
	d.stepMu.Unlock()
}

func (d *diagStats) stepReport() map[string]any {
	d.stepMu.Lock()
	defer d.stepMu.Unlock()
	st := map[string]int64{}
	for k, v := range d.steps {
		st[k] = v
	}
	apps := map[string]int64{}
	for k, v := range d.stepApps {
		apps[strconv.Itoa(k)] = v
	}
	return map[string]any{"steps": st, "by_app": apps, "last_error": d.stepErr, "last_connections": append([]string(nil), d.conns...)}
}

var diag = newDiag()

func newDiag() *diagStats {
	d := &diagStats{started: time.Now()}
	d.dnsTime.limit = 1000
	d.tcpDialTime.limit = 3000
	d.quicHold.limit = 300
	return d
}

type problemLine struct {
	at, text string
	n        int
}

// problem records a problem; the same problem again only updates its time and count.
func (d *diagStats) problem(format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	now := time.Now().Format("15:04:05")
	d.errMu.Lock()
	defer d.errMu.Unlock()
	for i, p := range d.errors {
		if p.text == text {
			p.at, p.n = now, p.n+1
			d.errors = append(append(d.errors[:i:i], d.errors[i+1:]...), p)
			return
		}
	}
	d.errors = append(d.errors, problemLine{now, text, 1})
	if len(d.errors) > 15 {
		d.errors = d.errors[len(d.errors)-15:]
	}
}

func (d *diagStats) problemLines() []string {
	d.errMu.Lock()
	defer d.errMu.Unlock()
	out := make([]string, 0, len(d.errors))
	for _, p := range d.errors {
		l := p.at + " " + p.text
		if p.n > 1 {
			l += fmt.Sprintf(" (%d times)", p.n)
		}
		out = append(out, l)
	}
	return out
}

// DNS answer times: a query forwarded to the real server is remembered until its answer.
type dnsWaitKey struct {
	client netip.AddrPort
	id     uint16
}

var (
	dnsWaitMu sync.Mutex
	dnsWait   = map[dnsWaitKey]dnsWaiting{}
)

type dnsWaiting struct {
	at   time.Time
	name string
	uid  int
}

func dnsSent(client netip.AddrPort, msg []byte, name string, uid int) {
	if len(msg) < 2 {
		return
	}
	diag.dnsForwarded.Add(1)
	dnsWaitMu.Lock()
	if len(dnsWait) < 4096 {
		dnsWait[dnsWaitKey{client, uint16(msg[0])<<8 | uint16(msg[1])}] = dnsWaiting{time.Now(), name, uid}
	}
	dnsWaitMu.Unlock()
}

func dnsReceived(client netip.AddrPort, msg []byte) (dnsWaiting, bool) {
	if len(msg) < 2 {
		return dnsWaiting{}, false
	}
	k := dnsWaitKey{client, uint16(msg[0])<<8 | uint16(msg[1])}
	dnsWaitMu.Lock()
	t, ok := dnsWait[k]
	delete(dnsWait, k)
	dnsWaitMu.Unlock()
	if ok {
		diag.dnsAnswered.Add(1)
		diag.dnsTime.add(time.Since(t.at).Milliseconds())
	}
	return t, ok
}

// dnsSweep counts queries that got no answer within 5 seconds.
func dnsSweep() {
	dnsWaitMu.Lock()
	defer dnsWaitMu.Unlock()
	var names []string
	lost := 0
	for k, t := range dnsWait {
		if time.Since(t.at) > 5*time.Second {
			delete(dnsWait, k)
			diag.dnsLost.Add(1)
			lost++
			if n := safeHost(t.name); len(names) < 4 && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	// One line per check, so a burst doesn't push other problems out of the list.
	if lost > 0 {
		diag.problem("DNS: %d lookups got no answer (%s)", lost, strings.Join(names, ", "))
	}
}

// Diagnostics returns the debug information as JSON.
func Diagnostics() string {
	mu.Lock()
	e := current
	mu.Unlock()
	d := diag
	r := map[string]any{
		"engine_running":             e != nil,
		"counting_since":             d.started.Format("15:04:05"),
		"packets":                    map[string]int64{"from_apps": d.pktsFromApps.Load(), "to_apps": d.pktsToApps.Load(), "tun_write_errors": d.tunWriteErrors.Load()},
		"dns":                        map[string]any{"forwarded": d.dnsForwarded.Load(), "answered": d.dnsAnswered.Load(), "no_answer_5s": d.dnsLost.Load(), "ipv6_lookups_skipped": d.aaaaSkipped.Load(), "answer_time": d.dnsTime.report(), "upstream": upstreamDNS().String()},
		"direct_tcp":                 map[string]any{"dials": d.tcpDials.Load(), "failed": d.tcpDialFailed.Load(), "connect_time": d.tcpDialTime.report()},
		"direct_udp":                 map[string]int64{"dial_failed": d.udpDialFailed.Load()},
		"quic":                       map[string]any{"checked": d.quicChecked.Load(), "name_found": d.quicNamed.Load(), "no_name": d.quicNoName.Load(), "blocked": d.quicBlocked.Load(), "other_version_refused": d.quicForeign.Load(), "hold_time": d.quicHold.report()},
		"https_filtered_connections": d.httpsFiltered.Load(),
		"http_filtered_connections":  d.httpFiltered.Load(),
		"https_status":               json.RawMessage(HTTPSStatus()),
		"page_filtering":             d.stepReport(),
		"refused":                    map[string]int64{"ipv6_no_route": d.v6Refused.Load(), "udp_unreachable": d.unreachableSent.Load(), "tcp_reset": d.resetsSent.Load()},
		"options":                    opts.Load(),
		"tunnel":                     json.RawMessage(WGStatus()),
	}
	if v, ok := lastPanic.Load().(string); ok && v != "" {
		r["last_crash"] = v
	}
	if e != nil {
		e.flowsMu.Lock()
		n := len(e.flows)
		var tcp, udp, finishing, stopped int
		for k, f := range e.flows {
			if k.proto == protoTCP {
				tcp++
			} else {
				udp++
			}
			if f.closing.Load() {
				finishing++
			}
			if f.blocked != 0 || f.refused.Load() {
				stopped++
			}
		}
		e.flowsMu.Unlock()
		r["open_connections"] = n
		r["open_connections_detail"] = map[string]int{"tcp": tcp, "udp": udp, "finished_leaving_soon": finishing, "stopped_by_aspida": stopped}
		r["ipv6"] = e.v6
		r["mtu"] = e.mtu
		r["engine_started"] = e.startedAt.Format("15:04:05")
		if e.wg != nil {
			r["tunnel_packet_limit"] = tunnelInnerLimit(e.mtu)
		}
	}
	r["recent_problems"] = d.problemLines()
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b)
}
