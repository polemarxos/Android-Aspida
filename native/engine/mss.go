package engine

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

// Fitting tunnel packets into small networks. WireGuard adds up to 80 bytes (outer IP, UDP,
// WireGuard header and padding). On a network with a small MTU (some mobile networks use 1280)
// a full-size packet from the VPN no longer fits once wrapped, and the phone refuses to send it:
// the tunnel looks connected, but pages hang. So TCP connections through the tunnel are told to
// use smaller segments (MSS clamping), and anything still too big is split by the phone.

// tunnelInnerLimit is the largest packet that fits in the tunnel without splitting, or 0 if
// every packet fits.
func tunnelInnerLimit(tunMTU int) int {
	path := opts.Load().PathMTU
	if path <= 0 {
		return 0
	}
	limit := (path - 80) &^ 15 // WireGuard pads to 16 bytes
	if limit >= tunMTU || limit < 576 {
		return 0
	}
	return limit
}

// clampMSS lowers the MSS option of a TCP SYN so the other side never sends segments that make
// packets bigger than limit. It returns true if the packet was changed.
func clampMSS(pkt []byte, limit int) bool {
	if limit <= 0 {
		return false
	}
	p, ok := parsePacket(pkt)
	if !ok || p.proto != protoTCP || p.tcpFlags&tcpSYN == 0 {
		return false
	}
	ipHdr := 20
	if p.ver == 6 {
		ipHdr = 40
	}
	mss := limit - ipHdr - 20
	t := pkt[p.ipHdrLen:]
	if len(t) < 20 {
		return false
	}
	doff := int(t[12]>>4) * 4
	if doff < 20 || len(t) < doff {
		return false
	}
	opt := t[20:doff]
	for i := 0; i < len(opt); {
		switch opt[i] {
		case 0:
			return false
		case 1:
			i++
			continue
		}
		if i+1 >= len(opt) || opt[i+1] < 2 || i+int(opt[i+1]) > len(opt) {
			return false
		}
		if opt[i] == 2 && opt[i+1] == 4 {
			if int(binary.BigEndian.Uint16(opt[i+2:])) <= mss {
				return false
			}
			binary.BigEndian.PutUint16(opt[i+2:], uint16(mss))
			fixChecksums(pkt)
			diag.mssClamped.Add(1)
			return true
		}
		i += int(opt[i+1])
	}
	return false
}

// smallPathBind wraps WireGuard's sockets for networks with a small MTU: the phone may split
// (fragment) packets that are still too big instead of refusing them, and big packets are sent
// one by one (batched sends can't be split).
type smallPathBind struct {
	conn.Bind
	mtu int
}

func (b *smallPathBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err == nil {
		allowFragments(b.Bind)
	}
	return fns, actual, err
}

func (b *smallPathBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	limit := tunnelInnerLimit(b.mtu)
	if limit == 0 || len(bufs) < 2 {
		return b.Bind.Send(bufs, ep)
	}
	big := false
	for _, buf := range bufs {
		if len(buf) > limit+32 {
			big = true
			break
		}
	}
	if !big {
		return b.Bind.Send(bufs, ep)
	}
	diag.wgSplitSends.Add(1)
	var first error
	for i := range bufs {
		if err := b.Bind.Send(bufs[i:i+1], ep); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// allowFragments turns off "don't fragment" on the sockets (where the bind gives access to them:
// Android).
func allowFragments(b conn.Bind) {
	s, ok := b.(conn.PeekLookAtSocketFd)
	if !ok {
		return
	}
	if fd, err := s.PeekLookAtSocketFd4(); err == nil {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
	}
	if fd, err := s.PeekLookAtSocketFd6(); err == nil {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DONT)
	}
}
