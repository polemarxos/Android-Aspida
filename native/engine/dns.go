package engine

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	dnsTypeA     = 1
	dnsTypeCNAME = 5
	dnsTypeAAAA  = 28
	dnsTypeSVCB  = 64
	dnsTypeHTTPS = 65
)

type dnsQuestion struct {
	id    uint16
	name  string // lower case, no trailing dot
	qtype uint16
	qEnd  int // offset just after the question section
}

var errDNS = errors.New("bad dns message")

// readName reads a (possibly compressed) domain name starting at off and returns it with the
// offset after the name in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, errDNS
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if end < 0 {
				end = off
			}
			return strings.ToLower(sb.String()), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errDNS
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 20 {
				return "", 0, errDNS
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errDNS
		default:
			off++
			if off+l > len(msg) {
				return "", 0, errDNS
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(msg[off : off+l])
			off += l
			if sb.Len() > 255 {
				return "", 0, errDNS
			}
		}
	}
}

// parseDNSQuery reads the first question of a DNS query.
func parseDNSQuery(msg []byte) (dnsQuestion, error) {
	var q dnsQuestion
	if len(msg) < 12 {
		return q, errDNS
	}
	if msg[2]&0x80 != 0 { // a response, not a query
		return q, errDNS
	}
	if binary.BigEndian.Uint16(msg[4:6]) < 1 {
		return q, errDNS
	}
	q.id = binary.BigEndian.Uint16(msg[0:2])
	name, off, err := readName(msg, 12)
	if err != nil || off+4 > len(msg) {
		return q, errDNS
	}
	q.name = name
	q.qtype = binary.BigEndian.Uint16(msg[off : off+2])
	q.qEnd = off + 4
	return q, nil
}

// blockedDNSResponse answers a query for a blocked name: A and AAAA get the unspecified
// address (apps then fail at once instead of retrying), everything else gets NXDOMAIN.
func blockedDNSResponse(query []byte, q dnsQuestion) []byte {
	resp := make([]byte, q.qEnd, q.qEnd+28)
	copy(resp, query[:q.qEnd])
	resp[2] = 0x80 | (query[2] & 0x79) // QR, keep opcode and RD
	resp[3] = 0x80                     // RA, rcode 0
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	var rdata []byte
	switch q.qtype {
	case dnsTypeA:
		rdata = make([]byte, 4)
	case dnsTypeAAAA:
		rdata = make([]byte, 16)
	}
	if rdata == nil {
		if q.qtype == dnsTypeHTTPS {
			// No answer, no error: the client then uses A/AAAA (which are blocked too).
			return resp
		}
		resp[3] |= 3 // NXDOMAIN
		return resp
	}
	binary.BigEndian.PutUint16(resp[6:8], 1)
	rr := make([]byte, 12)
	rr[0], rr[1] = 0xc0, 0x0c
	binary.BigEndian.PutUint16(rr[2:4], q.qtype)
	binary.BigEndian.PutUint16(rr[4:6], 1)
	binary.BigEndian.PutUint32(rr[6:10], blockedTTL(q.name))
	binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
	resp = append(resp, rr...)
	resp = append(resp, rdata...)
	return resp
}

// Android keeps DNS answers in one cache that every app shares. A name some apps get blocked
// and others get for real (browsers whose pages Aspida filters reach some ad servers for
// stand-ins) must not be kept there, or an answer meant for one app reaches another. Such
// answers get a time to live of 0.

// sharedRisk tells whether apps can get different answers for this name.
func sharedRisk(name string) bool {
	o := opts.Load()
	if o == nil || !o.AdBlock {
		return false
	}
	return (blocklist.Load().Blocked(name) || appList.Load().Blocked(name)) && pageFilter.Load().HandlesServer(name)
}

// dnsCNAMEs returns the names a DNS answer's CNAME records point to.
func dnsCNAMEs(msg []byte) []string {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return nil
		}
		off = o + 4
	}
	var out []string
	for i := 0; i < an && i < 64; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[o : o+2])
		rd := o + 10
		rdlen := int(binary.BigEndian.Uint16(msg[o+8 : o+10]))
		if rd+rdlen > len(msg) {
			break
		}
		if typ == 5 {
			if t, _, err := readName(msg, rd); err == nil && t != "" {
				out = append(out, strings.TrimSuffix(strings.ToLower(t), "."))
			}
		}
		off = rd + rdlen
	}
	return out
}

func blockedTTL(name string) uint32 {
	if sharedRisk(name) {
		return 0
	}
	return 60
}

// zeroTTLs sets every record's time to live to 0 in a DNS answer, so it isn't cached.
func zeroTTLs(msg []byte) bool {
	if len(msg) < 12 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	rr := int(binary.BigEndian.Uint16(msg[6:8])) + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return false
		}
		off = o + 4
	}
	changed := false
	for i := 0; i < rr && i < 128; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[o : o+2])
		if typ != 41 { // the OPT record's "TTL" holds flags, not a time
			binary.BigEndian.PutUint32(msg[o+4:o+8], 0)
			changed = true
		}
		off = o + 10 + int(binary.BigEndian.Uint16(msg[o+8:o+10]))
		if off > len(msg) {
			break
		}
	}
	return changed
}

// dnsAnswers returns the question name and the A/AAAA addresses of a DNS response, so that
// later connections to those addresses can be shown with a name.
func dnsAnswers(msg []byte) (string, []netip.Addr) {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return "", nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var qname string
	for i := 0; i < qd; i++ {
		name, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return "", nil
		}
		if i == 0 {
			qname = name
		}
		off = o + 4
	}
	var addrs []netip.Addr
	for i := 0; i < an && i < 64; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[o : o+2])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8 : o+10]))
		rd := o + 10
		if rd+rdlen > len(msg) {
			break
		}
		switch {
		case typ == dnsTypeA && rdlen == 4:
			addrs = append(addrs, netip.AddrFrom4([4]byte(msg[rd:rd+4])))
		case typ == dnsTypeAAAA && rdlen == 16:
			addrs = append(addrs, netip.AddrFrom16([16]byte(msg[rd:rd+16])))
		}
		off = rd + rdlen
	}
	return qname, addrs
}

// nxdomainResponse answers "no such name".
func nxdomainResponse(query []byte, q dnsQuestion) []byte { return rcodeResponse(query, q, 3) }

// noAnswerResponse answers "the name exists but has no record of this type".
func noAnswerResponse(query []byte, q dnsQuestion) []byte { return rcodeResponse(query, q, 0) }

func rcodeResponse(query []byte, q dnsQuestion, rcode byte) []byte {
	resp := make([]byte, q.qEnd)
	copy(resp, query[:q.qEnd])
	resp[2] = 0x80 | (query[2] & 0x79)
	resp[3] = 0x80 | rcode
	binary.BigEndian.PutUint16(resp[4:6], 1)
	for i := 6; i < 12; i++ {
		resp[i] = 0
	}
	return resp
}

// firefoxCanary is Firefox's signal: if this name doesn't exist, Firefox uses the phone's DNS
// instead of its own encrypted DNS, so ad blocking works in Firefox too.
const firefoxCanary = "use-application-dns.net"
