package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// realClientHello makes the ClientHello Go's own QUIC client would send.
func realClientHello(t *testing.T, name string) []byte {
	t.Helper()
	c := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: name, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}})
	c.SetTransportParameters([]byte{})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for {
		ev := c.NextEvent()
		switch ev.Kind {
		case tls.QUICWriteData:
			return append([]byte(nil), ev.Data...)
		case tls.QUICNoEvent:
			t.Fatal("no ClientHello")
		}
	}
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	default:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	}
}

type cryptoPart struct {
	off  uint64
	data []byte
}

// buildInitial makes a protected client Initial packet the way a QUIC client does.
func buildInitial(t *testing.T, version uint32, dcid []byte, pn uint32, parts []cryptoPart) []byte {
	t.Helper()
	k, err := newQUICKeys(version, dcid)
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	for _, p := range parts {
		payload = append(payload, 0x06)
		payload = appendVarint(payload, p.off)
		payload = appendVarint(payload, uint64(len(p.data)))
		payload = append(payload, p.data...)
	}
	for len(payload) < 1100 { // clients pad Initials to 1200 bytes
		payload = append(payload, 0)
	}
	typ := byte(0)
	if version == quicV2 {
		typ = 1
	}
	hdr := []byte{0xc0 | typ<<4 | 3} // 4-byte packet number
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // no source ID
	hdr = append(hdr, 0) // no token
	hdr = appendVarint(hdr, uint64(4+len(payload)+16))
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	nonce := append([]byte(nil), k.iv...)
	for i := 0; i < 4; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	pkt := k.aead.Seal(append([]byte(nil), hdr...), nonce, payload, hdr)
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

// clientInitials sends a ClientHello the way real clients do: in Initial packets that each fit
// in 1200 bytes.
func clientInitials(t *testing.T, version uint32, dcid []byte, name string) [][]byte {
	ch := realClientHello(t, name)
	var out [][]byte
	for off := 0; off < len(ch); off += 1000 {
		end := min(off+1000, len(ch))
		out = append(out, buildInitial(t, version, dcid, uint32(len(out)), []cryptoPart{{uint64(off), ch[off:end]}}))
	}
	return out
}

func TestQUICKeys(t *testing.T) {
	// RFC 9001, appendix A.1.
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k, err := newQUICKeys(quicV1, dcid)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.iv) != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("iv %x", k.iv)
	}
	mask := make([]byte, 16)
	sample, _ := hex.DecodeString("d1b1c98dd7689fb8ec11d242b123dc9b")
	k.hp.Encrypt(mask, sample)
	if hex.EncodeToString(mask[:5]) != "437b9aec36" { // RFC 9001 A.2
		t.Fatalf("hp mask %x", mask[:5])
	}
}

func TestQUICServerName(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, v := range []uint32{quicV1, quicV2} {
		var q quicHello
		var sni string
		var done bool
		for _, d := range clientInitials(t, v, dcid, "ads.example.com") {
			if len(d) > 1252 {
				t.Fatalf("Initial too big: %d", len(d))
			}
			sni, done = q.feed(d)
		}
		if !done || sni != "ads.example.com" {
			t.Fatalf("v%x: %q %v", v, sni, done)
		}
	}

	// Like Chrome: a ClientHello split over two packets, pieces out of order.
	ch := realClientHello(t, "www.example.org")
	ch = append(ch, make([]byte, 1500)...) // a big (post-quantum) key share makes it longer
	l := len(ch) - 4
	ch[1], ch[2], ch[3] = byte(l>>16), byte(l>>8), byte(l)
	mid := len(ch) / 2
	var q quicHello
	if _, done := q.feed(buildInitial(t, quicV1, dcid, 0, []cryptoPart{{uint64(mid), ch[mid : mid+200]}, {0, ch[:mid]}})); done {
		t.Fatal("done after half")
	}
	sni, done := q.feed(buildInitial(t, quicV1, dcid, 1, []cryptoPart{{uint64(mid + 200), ch[mid+200:]}}))
	if !done || sni != "www.example.org" {
		t.Fatalf("split: %q %v", sni, done)
	}

	// Not QUIC, or a connection already running: passed on at once.
	for _, d := range [][]byte{[]byte("hello"), {0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		var q quicHello
		if sni, done := q.feed(d); !done || sni != "" {
			t.Fatalf("%q: %q %v", d, sni, done)
		}
	}
}

// Without IPv6, UDP over IPv6 (QUIC) is answered "unreachable" at once, like TCP gets a reset.
func TestNoIPv6Refused(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := &Engine{tun: w}
	src, dst := netip.MustParseAddrPort("[fd00:a5:1d::1]:5000"), netip.MustParseAddrPort("[2a00:1450::1]:443")
	e.outbound(buildUDP(src, dst, []byte("quic")))
	w.Close()
	got, _ := io.ReadAll(r)
	p, ok := parsePacket(got)
	if !ok || p.ver != 6 || p.proto != protoICMPv6 || p.dst != src.Addr() {
		t.Fatalf("no ICMPv6 unreachable: %x", got)
	}
	if strings.Contains(Diagnostics(), `"ipv6_no_route": 0`) {
		t.Fatalf("not counted: %s", Diagnostics())
	}
}

func TestQUICOtherVersion(t *testing.T) {
	pkt := func(first byte, version uint32) []byte {
		b := []byte{first, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0}
		binary.BigEndian.PutUint32(b[1:5], version)
		return append(b, make([]byte, 1200)...)
	}
	for _, c := range []struct {
		name    string
		d       []byte
		foreign bool
	}{
		{"probe version", pkt(0xc0, 0x1a2a3a4a), true},
		{"Google QUIC Q050", pkt(0xc0, 0x51303530), true},
		{"version negotiation", pkt(0x80, 0), false},
		{"short header", append([]byte{0x40}, make([]byte, 100)...), false},
	} {
		q := &quicHello{}
		_, done := q.feed(c.d)
		if !done || q.foreign != c.foreign {
			t.Errorf("%s: done %v foreign %v", c.name, done, q.foreign)
		}
	}
	// A real (v1) Initial is read as before.
	q := &quicHello{}
	for _, d := range clientInitials(t, quicV1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "ads.example.com") {
		if name, done := q.feed(d); done {
			if name != "ads.example.com" || q.foreign {
				t.Fatalf("v1 Initial: %q foreign %v", name, q.foreign)
			}
			return
		}
	}
	t.Fatal("v1 Initial not read")
}
