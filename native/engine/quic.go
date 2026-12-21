package engine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// QUIC (HTTP/3) encrypts everything, but the keys of a connection's first ("Initial") packets
// are made from public values (RFC 9001 §5.2), so that any QUIC server can read them. That lets
// Aspida read the server name in the ClientHello, the same way as for HTTPS over TCP, without
// breaking the connection or decrypting anything else.

const (
	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf
)

var (
	quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// quicKeys are the client's Initial packet keys of one connection.
type quicKeys struct {
	version uint32
	aead    cipher.AEAD
	iv      []byte
	hp      cipher.Block
}

func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // no context
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}

func newQUICKeys(version uint32, dcid []byte) (*quicKeys, error) {
	salt, prefix := quicSaltV1, "quic "
	if version == quicV2 {
		salt, prefix = quicSaltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, err
	}
	client := hkdfExpandLabel(initial, "client in", 32)
	block, err := aes.NewCipher(hkdfExpandLabel(client, prefix+"key", 16))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hkdfExpandLabel(client, prefix+"hp", 16))
	if err != nil {
		return nil, err
	}
	return &quicKeys{version, aead, hkdfExpandLabel(client, prefix+"iv", 12), hp}, nil
}

// readVarint reads a QUIC variable-length integer.
func readVarint(b []byte) (v uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, true
}

var errNotInitial = errors.New("not a QUIC Initial packet")

// isInitial tells whether a long-header packet type is Initial in this QUIC version.
func isInitial(first byte, version uint32) bool {
	t := (first >> 4) & 3
	return version == quicV1 && t == 0 || version == quicV2 && t == 1
}

// quicHello collects the ClientHello of one QUIC connection over its first datagrams.
type quicHello struct {
	keys  *quicKeys
	data  []byte // CRYPTO stream bytes, by offset
	have  []bool // which bytes of data arrived
	seen  int
	ended bool
	// foreign: the first packet is QUIC of a version Aspida can't read (Google's older QUIC,
	// a test probe): the server name can't be checked.
	foreign bool
}

const quicHelloMax = 16 * 1024

// feed reads one UDP datagram from the client. done means no more datagrams are needed; sni is
// the server name if one was found.
func (q *quicHello) feed(d []byte) (sni string, done bool) {
	q.seen++
	initials := 0
	for len(d) > 0 {
		if d[0]&0x80 == 0 { // short header: the handshake is over (or this isn't QUIC)
			break
		}
		if len(d) < 7 {
			break
		}
		version := binary.BigEndian.Uint32(d[1:5])
		if version != quicV1 && version != quicV2 {
			if q.seen == 1 && initials == 0 && version != 0 {
				q.foreign = true
			}
			break
		}
		n, initial, err := q.packet(d, version)
		if err != nil {
			break
		}
		if initial {
			initials++
		}
		d = d[n:]
	}
	if initials == 0 {
		return "", true // nothing we can read: let the connection be
	}
	if name, complete := q.hello(); complete {
		return name, true
	}
	if q.seen >= 8 {
		return "", true
	}
	return "", false
}

// packet reads one long-header packet; n is its full length (packets can be coalesced).
func (q *quicHello) packet(d []byte, version uint32) (n int, initial bool, err error) {
	i := 5
	dcidLen := int(d[i])
	i++
	if dcidLen > 20 || len(d) < i+dcidLen+1 {
		return 0, false, errNotInitial
	}
	dcid := d[i : i+dcidLen]
	i += dcidLen
	scidLen := int(d[i])
	i++
	if scidLen > 20 || len(d) < i+scidLen {
		return 0, false, errNotInitial
	}
	i += scidLen
	initial = isInitial(d[0], version)
	if initial {
		tokLen, m, ok := readVarint(d[i:])
		if !ok || uint64(len(d)-i-m) < tokLen {
			return 0, false, errNotInitial
		}
		i += m + int(tokLen)
	} else if (d[0]>>4)&3 == 3 && version == quicV1 || (d[0]>>4)&3 == 0 && version == quicV2 {
		return len(d), false, nil // Retry: has no Length field and is the rest of the datagram
	}
	length, m, ok := readVarint(d[i:])
	if !ok || uint64(len(d)-i-m) < length {
		return 0, false, errNotInitial
	}
	pnOffset := i + m
	end := pnOffset + int(length)
	if !initial {
		return end, false, nil
	}
	if q.keys == nil {
		// Every Initial of a connection uses the keys made from the first one's destination ID.
		if q.keys, err = newQUICKeys(version, dcid); err != nil {
			return 0, false, err
		}
	}
	if q.keys.version != version || length < 20 {
		return end, false, nil
	}
	// Remove header protection.
	pkt := make([]byte, end)
	copy(pkt, d[:end])
	mask := make([]byte, 16)
	q.keys.hp.Encrypt(mask, pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&3) + 1
	var pn uint64
	for k := 0; k < pnLen; k++ {
		pkt[pnOffset+k] ^= mask[1+k]
		pn = pn<<8 | uint64(pkt[pnOffset+k])
	}
	nonce := make([]byte, 12)
	copy(nonce, q.keys.iv)
	for k := 0; k < 8; k++ {
		nonce[11-k] ^= byte(pn >> (8 * k))
	}
	hdr := pkt[:pnOffset+pnLen]
	plain, err := q.keys.aead.Open(nil, nonce, pkt[pnOffset+pnLen:], hdr)
	if err != nil {
		return end, false, nil // not for us (or damaged): skip this packet
	}
	q.frames(plain)
	return end, true, nil
}

// frames takes the CRYPTO data out of a decrypted Initial packet.
func (q *quicHello) frames(b []byte) {
	for len(b) > 0 {
		switch b[0] {
		case 0x00, 0x01: // PADDING, PING
			b = b[1:]
		case 0x06: // CRYPTO
			off, n1, ok1 := readVarint(b[1:])
			if !ok1 {
				return
			}
			ln, n2, ok2 := readVarint(b[1+n1:])
			if !ok2 {
				return
			}
			start := 1 + n1 + n2
			if uint64(len(b)-start) < ln {
				return
			}
			q.add(off, b[start:start+int(ln)])
			b = b[start+int(ln):]
		case 0x02, 0x03: // ACK
			rest, ok := skipAck(b)
			if !ok {
				return
			}
			b = rest
		default: // CONNECTION_CLOSE or anything else: nothing more we need
			return
		}
	}
}

func skipAck(b []byte) ([]byte, bool) {
	ecn := b[0] == 0x03
	b = b[1:]
	fields := 3 // largest, delay, range count
	var count uint64
	for k := 0; k < fields; k++ {
		v, n, ok := readVarint(b)
		if !ok {
			return nil, false
		}
		if k == 2 {
			count = v
		}
		b = b[n:]
	}
	if count > 256 {
		return nil, false
	}
	rest := 1 + 2*int(count) // first range, then gap+range pairs
	if ecn {
		rest += 3
	}
	for k := 0; k < rest; k++ {
		_, n, ok := readVarint(b)
		if !ok {
			return nil, false
		}
		b = b[n:]
	}
	return b, true
}

func (q *quicHello) add(off uint64, data []byte) {
	end := off + uint64(len(data))
	if end > quicHelloMax {
		q.ended = true
		return
	}
	if int(end) > len(q.data) {
		q.data = append(q.data, make([]byte, int(end)-len(q.data))...)
		q.have = append(q.have, make([]bool, int(end)-len(q.have))...)
	}
	copy(q.data[off:], data)
	for k := off; k < end; k++ {
		q.have[k] = true
	}
}

// hello returns the server name once the whole ClientHello has arrived.
func (q *quicHello) hello() (sni string, complete bool) {
	if q.ended {
		return "", true
	}
	if len(q.have) < 4 || !q.have[0] || !q.have[1] || !q.have[2] || !q.have[3] {
		return "", false
	}
	if q.data[0] != 1 { // not a ClientHello
		return "", true
	}
	need := 4 + (int(q.data[1])<<16 | int(q.data[2])<<8 | int(q.data[3]))
	if need > quicHelloMax {
		return "", true
	}
	if len(q.have) < need {
		return "", false
	}
	for k := 0; k < need; k++ {
		if !q.have[k] {
			return "", false
		}
	}
	// parseSNI reads a TLS record; QUIC carries the handshake message without one.
	rec := make([]byte, 5, 5+need)
	rec[0], rec[1], rec[2] = 22, 3, 1
	binary.BigEndian.PutUint16(rec[3:], uint16(need))
	return parseSNI(append(rec, q.data[:need]...)), true
}
