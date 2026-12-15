package engine

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

// packet is a parsed view of an IPv4 or IPv6 packet. The slices point into the original buffer.
type packet struct {
	ver      int
	proto    int
	src, dst netip.Addr
	sport    uint16
	dport    uint16
	ipHdrLen int // offset of the transport header
	l4Len    int // length of the transport header (TCP/UDP)
	payload  []byte
	tcpFlags byte
	seq, ack uint32
	raw      []byte // the whole packet
}

func (p *packet) srcAP() netip.AddrPort { return netip.AddrPortFrom(p.src, p.sport) }
func (p *packet) dstAP() netip.AddrPort { return netip.AddrPortFrom(p.dst, p.dport) }

// parsePacket parses the IP header and, for TCP and UDP, the ports. Fragments after the first
// and unknown protocols are returned with ports 0.
func parsePacket(b []byte) (packet, bool) {
	var p packet
	if len(b) < 1 {
		return p, false
	}
	p.ver = int(b[0] >> 4)
	switch p.ver {
	case 4:
		if len(b) < 20 {
			return p, false
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || total < ihl || total > len(b) {
			return p, false
		}
		b = b[:total]
		p.raw = b
		p.proto = int(b[9])
		p.src = netip.AddrFrom4([4]byte(b[12:16]))
		p.dst = netip.AddrFrom4([4]byte(b[16:20]))
		p.ipHdrLen = ihl
		// Not the first fragment: no transport header.
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return p, true
		}
	case 6:
		if len(b) < 40 {
			return p, false
		}
		plen := int(binary.BigEndian.Uint16(b[4:6]))
		if 40+plen > len(b) {
			return p, false
		}
		b = b[:40+plen]
		p.raw = b
		p.src = netip.AddrFrom16([16]byte(b[8:24]))
		p.dst = netip.AddrFrom16([16]byte(b[24:40]))
		next := int(b[6])
		off := 40
		// Skip the common extension headers.
		for i := 0; i < 8; i++ {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if off+8 > len(b) {
					return p, false
				}
				next2 := int(b[off])
				off += (int(b[off+1]) + 1) * 8
				next = next2
				continue
			case 44: // fragment
				if off+8 > len(b) {
					return p, false
				}
				fragOff := binary.BigEndian.Uint16(b[off+2:off+4]) >> 3
				next2 := int(b[off])
				off += 8
				next = next2
				if fragOff != 0 {
					p.proto = next
					p.ipHdrLen = off
					return p, true
				}
				continue
			}
			break
		}
		if off > len(b) {
			return p, false
		}
		p.proto = next
		p.ipHdrLen = off
	default:
		return p, false
	}
	l4 := b[p.ipHdrLen:]
	switch p.proto {
	case protoTCP:
		if len(l4) < 20 {
			return p, false
		}
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
		p.seq = binary.BigEndian.Uint32(l4[4:8])
		p.ack = binary.BigEndian.Uint32(l4[8:12])
		doff := int(l4[12]>>4) * 4
		if doff < 20 || doff > len(l4) {
			return p, false
		}
		p.tcpFlags = l4[13]
		p.l4Len = doff
		p.payload = l4[doff:]
	case protoUDP:
		if len(l4) < 8 {
			return p, false
		}
		p.sport = binary.BigEndian.Uint16(l4[0:2])
		p.dport = binary.BigEndian.Uint16(l4[2:4])
		p.l4Len = 8
		ulen := int(binary.BigEndian.Uint16(l4[4:6]))
		if ulen >= 8 && ulen <= len(l4) {
			p.payload = l4[8:ulen]
		} else {
			p.payload = l4[8:]
		}
	}
	return p, true
}

func checksumAdd(sum uint32, b []byte) uint32 {
	n := len(b)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if n%2 == 1 {
		sum += uint32(b[n-1]) << 8
	}
	return sum
}

func checksumFold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func pseudoSum(src, dst netip.Addr, proto int, length int) uint32 {
	var sum uint32
	s := src.AsSlice()
	d := dst.AsSlice()
	sum = checksumAdd(sum, s)
	sum = checksumAdd(sum, d)
	sum += uint32(proto)
	sum += uint32(length)
	return sum
}

// fixChecksums recomputes the IPv4 header checksum and the TCP/UDP checksum of a packet
// whose addresses or contents were changed.
func fixChecksums(b []byte) {
	p, ok := parsePacket(b)
	if !ok {
		return
	}
	if p.ver == 4 {
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:12], checksumFold(checksumAdd(0, b[:p.ipHdrLen])))
	}
	end := len(b)
	if p.ver == 4 {
		end = int(binary.BigEndian.Uint16(b[2:4]))
	} else {
		end = 40 + int(binary.BigEndian.Uint16(b[4:6]))
	}
	l4 := b[p.ipHdrLen:end]
	switch p.proto {
	case protoTCP:
		if len(l4) < 20 {
			return
		}
		l4[16], l4[17] = 0, 0
		sum := pseudoSum(p.src, p.dst, protoTCP, len(l4))
		binary.BigEndian.PutUint16(l4[16:18], checksumFold(checksumAdd(sum, l4)))
	case protoUDP:
		if len(l4) < 8 {
			return
		}
		l4[6], l4[7] = 0, 0
		sum := pseudoSum(p.src, p.dst, protoUDP, len(l4))
		c := checksumFold(checksumAdd(sum, l4))
		if c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(l4[6:8], c)
	}
}

// setAddr replaces the source (src=true) or destination address of a packet in place.
// Both addresses must be of the packet's family. Checksums must be fixed afterwards.
func setAddr(b []byte, ver int, src bool, a netip.Addr) {
	s := a.AsSlice()
	if ver == 4 {
		if src {
			copy(b[12:16], s)
		} else {
			copy(b[16:20], s)
		}
	} else {
		if src {
			copy(b[8:24], s)
		} else {
			copy(b[24:40], s)
		}
	}
}

// buildIP makes an IP packet from src to dst carrying the given transport segment
// (with its checksum still zero); the checksums are filled in.
func buildIP(src, dst netip.Addr, proto int, l4 []byte) []byte {
	var b []byte
	if src.Is4() {
		b = make([]byte, 20+len(l4))
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[6] = 0x40 // don't fragment
		b[8] = 64
		b[9] = byte(proto)
		copy(b[12:16], src.AsSlice())
		copy(b[16:20], dst.AsSlice())
		copy(b[20:], l4)
	} else {
		b = make([]byte, 40+len(l4))
		b[0] = 0x60
		binary.BigEndian.PutUint16(b[4:6], uint16(len(l4)))
		b[6] = byte(proto)
		b[7] = 64
		copy(b[8:24], src.AsSlice())
		copy(b[24:40], dst.AsSlice())
		copy(b[40:], l4)
	}
	fixChecksums(b)
	return b
}

// buildUDP makes a UDP packet.
func buildUDP(src, dst netip.AddrPort, payload []byte) []byte {
	l4 := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], src.Port())
	binary.BigEndian.PutUint16(l4[2:4], dst.Port())
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	copy(l4[8:], payload)
	return buildIP(src.Addr(), dst.Addr(), protoUDP, l4)
}

// buildRSTReply answers a TCP packet from an app with a reset, so the app gives up at once
// instead of waiting for a timeout.
func buildRSTReply(p *packet) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:2], p.dport)
	binary.BigEndian.PutUint16(l4[2:4], p.sport)
	var seq uint32
	if p.tcpFlags&tcpACK != 0 {
		seq = p.ack
	}
	ack := p.seq + uint32(len(p.payload))
	if p.tcpFlags&tcpSYN != 0 {
		ack++
	}
	if p.tcpFlags&tcpFIN != 0 {
		ack++
	}
	binary.BigEndian.PutUint32(l4[4:8], seq)
	binary.BigEndian.PutUint32(l4[8:12], ack)
	l4[12] = 5 << 4
	l4[13] = tcpRST | tcpACK
	return buildIP(p.dst, p.src, protoTCP, l4)
}

// buildRSTForward is a reset in the app's direction (towards the server), used to close the
// network side of a connection that was blocked after it started.
func buildRSTForward(p *packet) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:2], p.sport)
	binary.BigEndian.PutUint16(l4[2:4], p.dport)
	binary.BigEndian.PutUint32(l4[4:8], p.seq)
	l4[12] = 5 << 4
	l4[13] = tcpRST
	return buildIP(p.src, p.dst, protoTCP, l4)
}

// buildUnreachable answers a packet with ICMP "port unreachable", the network's way of saying
// "refused": a UDP app (like QUIC in a browser) then gives up at once instead of waiting.
func buildUnreachable(p *packet) []byte {
	if p.raw == nil {
		return nil
	}
	if p.ver == 4 {
		n := len(p.raw)
		if n > p.ipHdrLen+8 {
			n = p.ipHdrLen + 8
		}
		icmp := make([]byte, 8+n)
		icmp[0], icmp[1] = 3, 3 // destination unreachable, port unreachable
		copy(icmp[8:], p.raw[:n])
		binary.BigEndian.PutUint16(icmp[2:4], checksumFold(checksumAdd(0, icmp)))
		return buildIP(p.dst, p.src, protoICMP, icmp)
	}
	n := len(p.raw)
	if n > 1232 {
		n = 1232
	}
	icmp := make([]byte, 8+n)
	icmp[0], icmp[1] = 1, 4 // destination unreachable, port unreachable
	copy(icmp[8:], p.raw[:n])
	sum := pseudoSum(p.dst, p.src, protoICMPv6, len(icmp))
	binary.BigEndian.PutUint16(icmp[2:4], checksumFold(checksumAdd(sum, icmp)))
	return buildIP(p.dst, p.src, protoICMPv6, icmp)
}
