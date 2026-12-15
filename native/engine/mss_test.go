package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// synWithMSS builds a TCP SYN carrying an MSS option.
func synWithMSS(t *testing.T, src, dst string, mss uint16) []byte {
	t.Helper()
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	tcp := make([]byte, 24)
	binary.BigEndian.PutUint16(tcp[0:], s.Port())
	binary.BigEndian.PutUint16(tcp[2:], d.Port())
	tcp[12] = 6 << 4 // 24-byte header
	tcp[13] = tcpSYN
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	tcp[20], tcp[21] = 2, 4
	binary.BigEndian.PutUint16(tcp[22:], mss)
	var pkt []byte
	if s.Addr().Is4() {
		pkt = make([]byte, 20+len(tcp))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
		pkt[8], pkt[9] = 64, protoTCP
		a, b := s.Addr().As4(), d.Addr().As4()
		copy(pkt[12:], a[:])
		copy(pkt[16:], b[:])
		copy(pkt[20:], tcp)
	} else {
		pkt = make([]byte, 40+len(tcp))
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:], uint16(len(tcp)))
		pkt[6], pkt[7] = protoTCP, 64
		a, b := s.Addr().As16(), d.Addr().As16()
		copy(pkt[8:], a[:])
		copy(pkt[24:], b[:])
		copy(pkt[40:], tcp)
	}
	fixChecksums(pkt)
	return pkt
}

func TestMSSClamp(t *testing.T) {
	SetOptions(`{"pathMtu":1280}`)
	defer SetOptions(`{"adblock":true,"sni":true}`)
	limit := tunnelInnerLimit(1280)
	if limit != 1200 {
		t.Fatalf("limit for a 1280 network: %d", limit)
	}
	SetOptions(`{"pathMtu":1500}`)
	if tunnelInnerLimit(1280) != 0 {
		t.Fatal("clamping on a normal network")
	}
	SetOptions(`{"pathMtu":1280}`)

	for _, c := range []struct {
		src, dst string
		want     uint16
	}{{"10.0.0.2:5000", "1.2.3.4:443", 1160}, {"[fd00::2]:5000", "[2001:db8::1]:443", 1140}} {
		pkt := synWithMSS(t, c.src, c.dst, 1460)
		if !clampMSS(pkt, limit) {
			t.Fatalf("%s: not clamped", c.src)
		}
		p, _ := parsePacket(pkt)
		if got := binary.BigEndian.Uint16(pkt[p.ipHdrLen+22:]); got != c.want {
			t.Fatalf("%s: mss %d", c.src, got)
		}
		check := append([]byte(nil), pkt...)
		fixChecksums(check)
		if string(check) != string(pkt) {
			t.Fatalf("%s: checksum not updated", c.src)
		}
		// Already small: left alone.
		small := synWithMSS(t, c.src, c.dst, 1000)
		if clampMSS(small, limit) {
			t.Fatalf("%s: small MSS changed", c.src)
		}
	}
}

func TestIPv6PerPath(t *testing.T) {
	defer SetRoutes(`{"mode":0}`)
	defer SetOptions(`{"adblock":true,"sni":true}`)
	SetRoutes(`{"mode":2,"uids":[10300]}`) // 10300 skips the tunnel
	e := &Engine{v6: true, wg: &wgSink{}}
	SetOptions(`{"netIpv6":false}`)
	if !e.ipv6For(10301) || e.ipv6For(10300) {
		t.Fatal("network without IPv6: tunnel apps keep it, others don't")
	}
	SetOptions(`{"netIpv6":true}`)
	if !e.ipv6For(10300) {
		t.Fatal("network with IPv6")
	}
	e.v6 = false
	if e.ipv6For(10301) {
		t.Fatal("server without IPv6")
	}
}
