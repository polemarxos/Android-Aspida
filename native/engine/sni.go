package engine

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// parseSNI returns the server name of a TLS ClientHello, or "" if the data is not a complete
// ClientHello with a server name. HTTPS hides the address of a page, but not the name of the
// server, so ad servers can be recognised without decrypting anything.
func parseSNI(b []byte) string {
	// TLS record: type 22 (handshake), version, length
	if len(b) < 5 || b[0] != 22 || b[1] != 3 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	b = b[5:]
	if recLen < len(b) {
		b = b[:recLen]
	}
	// Handshake: type 1 (ClientHello), 3-byte length
	if len(b) < 4 || b[0] != 1 {
		return ""
	}
	b = b[4:]
	// version(2) random(32)
	if len(b) < 34 {
		return ""
	}
	b = b[34:]
	// session id
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return ""
	}
	b = b[1+int(b[0]):]
	// cipher suites
	if len(b) < 2 {
		return ""
	}
	n := int(binary.BigEndian.Uint16(b[0:2]))
	if len(b) < 2+n {
		return ""
	}
	b = b[2+n:]
	// compression methods
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return ""
	}
	b = b[1+int(b[0]):]
	// extensions
	if len(b) < 2 {
		return ""
	}
	n = int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if n < len(b) {
		b = b[:n]
	}
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b[0:2])
		l := int(binary.BigEndian.Uint16(b[2:4]))
		if len(b) < 4+l {
			return ""
		}
		ext := b[4 : 4+l]
		b = b[4+l:]
		if typ != 0 { // server_name
			continue
		}
		if len(ext) < 2 {
			return ""
		}
		list := ext[2:]
		for len(list) >= 3 {
			nt := list[0]
			nl := int(binary.BigEndian.Uint16(list[1:3]))
			if len(list) < 3+nl {
				return ""
			}
			if nt == 0 {
				return strings.TrimSuffix(strings.ToLower(string(list[3:3+nl])), ".")
			}
			list = list[3+nl:]
		}
		return ""
	}
	return ""
}

// httpHost returns the server name from the start of a plain HTTP request ("Host:" line),
// or "" if the data isn't an HTTP request or the line isn't in this first piece.
func httpHost(b []byte) string {
	sp := bytes.IndexByte(b, ' ')
	if sp < 3 || sp > 8 {
		return ""
	}
	for _, c := range b[:sp] {
		if c < 'A' || c > 'Z' {
			return ""
		}
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		end = len(b)
	}
	for _, line := range bytes.Split(b[:end], []byte("\r\n"))[1:] {
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			h := strings.ToLower(strings.TrimSpace(string(line[5:])))
			if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h, "]") {
				h = h[:i]
			}
			if validDomain(h) {
				return h
			}
			return ""
		}
	}
	return ""
}
