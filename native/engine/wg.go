package engine

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// wgSink is a WireGuard device whose "TUN" is the engine itself: allowed packets are queued
// for encryption, and decrypted packets go back through the engine to the apps.
type wgSink struct {
	e       *Engine
	dev     *device.Device
	in      chan []byte
	events  chan tun.Event
	closed  chan struct{}
	once    sync.Once
	mtu     int
	lastErr atomic.Pointer[string]
}

func newWGSink(e *Engine, mtu int, uapi string) (*wgSink, error) {
	s := &wgSink{
		e:      e,
		in:     make(chan []byte, 2048),
		events: make(chan tun.Event, 4),
		closed: make(chan struct{}),
		mtu:    mtu,
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			switch {
			case strings.Contains(format, "Received handshake response"):
				diag.wgHandshakes.Add(1)
			case strings.Contains(format, "did not complete"):
				diag.wgRetries.Add(1)
				diag.problem("WireGuard: "+format, args...)
			}
		},
		Errorf: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			s.lastErr.Store(&msg)
			diag.problem("WireGuard error: %s", msg)
		},
	}
	s.events <- tun.EventUp
	s.dev = device.NewDevice(wgTun{s}, &smallPathBind{Bind: conn.NewDefaultBind(), mtu: mtu}, logger)
	if err := s.dev.IpcSet(uapi); err != nil {
		s.dev.Close()
		return nil, err
	}
	if err := s.dev.Up(); err != nil {
		s.dev.Close()
		return nil, err
	}
	return s, nil
}

func (s *wgSink) Send(pkt []byte) {
	clampMSS(pkt, tunnelInnerLimit(s.mtu))
	select {
	case s.in <- pkt:
	default: // queue full: drop, TCP will resend
	}
}

func (s *wgSink) Close() { s.dev.Close() }

// status reads the peer state from the device.
func (s *wgSink) status() map[string]any {
	st := map[string]any{}
	text, err := s.dev.IpcGet()
	if err != nil {
		return st
	}
	var rx, tx, hs int64
	var endpoint string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "rx_bytes":
			rx += n
		case "tx_bytes":
			tx += n
		case "last_handshake_time_sec":
			if n > hs {
				hs = n
			}
		case "endpoint":
			if endpoint == "" {
				endpoint = v
			}
		}
	}
	st["rx"] = rx
	st["tx"] = tx
	st["handshake"] = hs
	st["endpoint"] = endpoint
	if p := s.lastErr.Load(); p != nil {
		st["error"] = *p
	}
	return st
}

// wgTun is the tun.Device given to WireGuard.
type wgTun struct{ s *wgSink }

func (t wgTun) File() *os.File { return nil }

func (t wgTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	s := t.s
	var pkt []byte
	select {
	case pkt = <-s.in:
	case <-s.closed:
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], pkt)
	n := 1
	for n < len(bufs) {
		select {
		case pkt = <-s.in:
			sizes[n] = copy(bufs[n][offset:], pkt)
			n++
		default:
			return n, nil
		}
	}
	return n, nil
}

func (t wgTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) > offset {
			clampMSS(b[offset:], tunnelInnerLimit(t.s.mtu))
			if tn := t.s.e.tnet.Load(); tn != nil && tn.deliver(b[offset:]) {
				continue // an answer for one of Aspida's own connections
			}
			t.s.e.toTun(b[offset:])
		}
	}
	return len(bufs), nil
}

func (t wgTun) MTU() (int, error)        { return t.s.mtu, nil }
func (t wgTun) Name() (string, error)    { return "aspida", nil }
func (t wgTun) Events() <-chan tun.Event { return t.s.events }
func (t wgTun) BatchSize() int           { return 16 }

// Close is called by the WireGuard device when it shuts down.
func (t wgTun) Close() error {
	t.s.once.Do(func() {
		close(t.s.closed)
		close(t.s.events)
	})
	return nil
}

// newPort moves WireGuard to a new local port. When a router or the network on the way forgets
// or blocks one UDP connection (the server still answers ping and other connections), a new
// port starts a fresh connection at once, without restarting anything else.
func (s *wgSink) newPort() error {
	if err := s.dev.IpcSet("listen_port=0\n"); err != nil {
		return err
	}
	// Greet the server from the new port right away, so a dead connection comes back in
	// about a second instead of at the next 5 s retry or the next key renewal.
	cfg, err := s.dev.IpcGet()
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(cfg, "\n") {
		hexKey, ok := strings.CutPrefix(line, "public_key=")
		if !ok {
			continue
		}
		var pk device.NoisePublicKey
		if b, err := hex.DecodeString(hexKey); err == nil && len(b) == len(pk) {
			copy(pk[:], b)
			if p := s.dev.LookupPeer(pk); p != nil {
				p.SendHandshakeInitiation(false)
			}
		}
	}
	return nil
}
