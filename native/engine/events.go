package engine

import (
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

// Actions recorded in the log.
const (
	ActAllowed  = 0
	ActFirewall = 1 // the app is blocked
	ActAd       = 2 // DNS name on a block list
	ActQUIC     = 3 // QUIC blocked so the app falls back to TLS over TCP
	ActSNI      = 4 // HTTPS server name on a block list
	ActNoTunnel = 5 // dropped: not routable through the WireGuard tunnel
	ActPage     = 6 // HTTPS filtering: an ad inside a page (address rule)
	ActDoH      = 7 // an app's own encrypted DNS, stopped so lookups go through Aspida
)

// Event is one line of the connection log.
type Event struct {
	Seq   int64  `json:"s"`
	Time  int64  `json:"t"` // unix ms
	UID   int    `json:"u"`
	Kind  string `json:"k"` // dns, tcp, udp
	Host  string `json:"h,omitempty"`
	Addr  string `json:"a,omitempty"`
	Port  int    `json:"p,omitempty"`
	Act   int    `json:"x"`
	QType int    `json:"q,omitempty"`
	Path  string `json:"pa,omitempty"` // page requests: the address path
}

type appStats struct {
	Allowed int64 `json:"allowed"`
	Blocked int64 `json:"blocked"`
	Up      int64 `json:"up"`
	Down    int64 `json:"down"`
	Last    int64 `json:"last"`
}

type totals struct {
	DNS        int64 `json:"dns"`
	DNSBlocked int64 `json:"dnsBlocked"`
	Conns      int64 `json:"conns"`
	FwBlocked  int64 `json:"fwBlocked"`
	SNIBlocked int64 `json:"sniBlocked"`
	QUIC       int64 `json:"quicBlocked"`
	Page       int64 `json:"pageBlocked"`
	Up         int64 `json:"up"`
	Down       int64 `json:"down"`
}

const ringSize = 4000

type eventLog struct {
	mu     sync.Mutex
	ring   []Event
	next   int64 // seq of the next event
	apps   map[int]*appStats
	totals totals
}

func newEventLog() *eventLog {
	return &eventLog{ring: make([]Event, ringSize), next: 1, apps: map[int]*appStats{}}
}

func (l *eventLog) app(uid int) *appStats {
	a := l.apps[uid]
	if a == nil {
		a = &appStats{}
		l.apps[uid] = a
	}
	return a
}

// safeHost keeps only the characters a host name can have: names come from the network and
// end up in a Java string, which must not get arbitrary bytes.
func safeHost(h string) string {
	if len(h) > 253 {
		h = h[:253]
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == ':') {
			b := []byte(h)
			for j := i; j < len(b); j++ {
				c := b[j]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == ':') {
					b[j] = '?'
				}
			}
			return string(b)
		}
	}
	return h
}

func (l *eventLog) add(e Event) {
	e.Host = safeHost(e.Host)
	e.Path = safePath(e.Path)
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Time = time.Now().UnixMilli()
	// The list of connections only when the user turned the log on; the counters always.
	if o := opts.Load(); o != nil && o.Log {
		e.Seq = l.next
		l.ring[l.next%ringSize] = e
		l.next++
	}
	a := l.app(e.UID)
	a.Last = e.Time
	if e.Act == ActAllowed {
		if e.Kind != "dns" {
			a.Allowed++
			l.totals.Conns++
		}
	} else if e.Act != ActQUIC { // QUIC isn't a block: the app just uses HTTPS instead
		a.Blocked++
	}
	switch e.Act {
	case ActFirewall, ActNoTunnel:
		l.totals.FwBlocked++
	case ActSNI:
		l.totals.SNIBlocked++
	case ActQUIC:
		l.totals.QUIC++
	case ActPage:
		l.totals.Page++
	}
	if e.Kind == "dns" {
		l.totals.DNS++
		if e.Act == ActAd {
			l.totals.DNSBlocked++
		}
	}
}

func (l *eventLog) bytes(uid int, up, down int) {
	l.mu.Lock()
	a := l.app(uid)
	a.Up += int64(up)
	a.Down += int64(down)
	l.totals.Up += int64(up)
	l.totals.Down += int64(down)
	l.mu.Unlock()
}

// since returns the events after seq (oldest first) as JSON.
func (l *eventLog) since(seq int64) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	first := l.next - ringSize
	if first < 1 {
		first = 1
	}
	if seq+1 > first {
		first = seq + 1
	}
	out := make([]Event, 0, l.next-first)
	for s := first; s < l.next; s++ {
		out = append(out, l.ring[s%ringSize])
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func (l *eventLog) statsJSON() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	apps := make(map[string]*appStats, len(l.apps))
	for uid, a := range l.apps {
		c := *a
		apps[itoa(uid)] = &c
	}
	b, _ := json.Marshal(struct {
		Totals totals               `json:"totals"`
		Apps   map[string]*appStats `json:"apps"`
	}{l.totals, apps})
	return string(b)
}

// clear empties the list of connections; the counters stay.
func (l *eventLog) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ring = make([]Event, ringSize)
	// keep counting seq upwards so readers notice nothing old is repeated
}

// resetStats sets every counter back to zero.
func (l *eventLog) resetStats() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.apps = map[int]*appStats{}
	l.totals = totals{}
}

// restore adds saved counters (the JSON of statsJSON) to the current ones, so statistics
// survive app updates and restarts.
func (l *eventLog) restore(js string) error {
	var in struct {
		Totals totals               `json:"totals"`
		Apps   map[string]*appStats `json:"apps"`
	}
	if err := json.Unmarshal([]byte(js), &in); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := &l.totals
	t.DNS += in.Totals.DNS
	t.DNSBlocked += in.Totals.DNSBlocked
	t.Conns += in.Totals.Conns
	t.FwBlocked += in.Totals.FwBlocked
	t.SNIBlocked += in.Totals.SNIBlocked
	t.QUIC += in.Totals.QUIC
	t.Page += in.Totals.Page
	t.Up += in.Totals.Up
	t.Down += in.Totals.Down
	for k, v := range in.Apps {
		uid, err := strconv.Atoi(k)
		if err != nil || v == nil {
			continue
		}
		a := l.app(uid)
		a.Allowed += v.Allowed
		a.Blocked += v.Blocked
		a.Up += v.Up
		a.Down += v.Down
		if v.Last > a.Last {
			a.Last = v.Last
		}
	}
	return nil
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// safePath keeps the printable ASCII of an address path.
func safePath(p string) string {
	b := []byte(p)
	for i, c := range b {
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			b[i] = '?'
		}
	}
	return string(b)
}
