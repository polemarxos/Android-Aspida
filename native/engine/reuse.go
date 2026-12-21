package engine

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Server connections a browser didn't need. Browsers open several connections to a site at
// once and use the first one that is ready; Aspida has already connected to the real server for
// each, so the ones the browser drops are kept a few seconds for its next connection to the same
// site instead of being thrown away.

const parkTime = 10 * time.Second
const parkMax = 4 // per site

type parked struct {
	c  *tls.Conn
	at time.Time
}

var (
	parkMu sync.Mutex
	parkM  = map[string][]*parked{}
)

// parkKey: same app, site, protocols offered, server address and route (tunnel or not).
func parkKey(uid int, sni string, protos []string, dst netip.AddrPort, tunnel bool) string {
	return fmt.Sprintf("%d|%s|%s|%s|%t", uid%100000, sni, strings.Join(protos, ","), dst, tunnel)
}

func park(key string, c *tls.Conn) {
	p := &parked{c: c, at: time.Now()}
	parkMu.Lock()
	list := append(parkM[key], p)
	if len(list) > parkMax {
		list[0].c.Close()
		list = list[1:]
	}
	parkM[key] = list
	parkMu.Unlock()
	diag.step("server_connection_kept")
	time.AfterFunc(parkTime, func() {
		parkMu.Lock()
		defer parkMu.Unlock()
		list := parkM[key]
		for i, q := range list {
			if q == p {
				q.c.Close()
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(parkM, key)
		} else {
			parkM[key] = list
		}
	})
}

// takeParked gives a kept connection that is still open, or nil.
func takeParked(key string) *tls.Conn {
	for {
		parkMu.Lock()
		list := parkM[key]
		if len(list) == 0 {
			parkMu.Unlock()
			return nil
		}
		p := list[len(list)-1]
		list = list[:len(list)-1]
		if len(list) == 0 {
			delete(parkM, key)
		} else {
			parkM[key] = list
		}
		parkMu.Unlock()
		if time.Since(p.at) < parkTime-time.Second {
			if pc, ok := p.c.NetConn().(*peekConn); ok && pc.alive() {
				return p.c
			}
		}
		p.c.Close()
	}
}

// peekConn lets Aspida check that a server hasn't closed a waiting connection without losing
// anything it already sent (a server often sends its first message right away).
type peekConn struct {
	net.Conn
	mu      sync.Mutex
	pending []byte
}

func (c *peekConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// alive tells whether the server still has the connection open (only while nobody reads it).
func (c *peekConn) alive() bool {
	buf := make([]byte, 16*1024)
	c.Conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
	n, err := c.Conn.Read(buf)
	c.Conn.SetReadDeadline(time.Time{})
	if n > 0 {
		c.mu.Lock()
		c.pending = append(c.pending, buf[:n]...)
		c.mu.Unlock()
	}
	if err == nil {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
