package engine

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// Blocklist holds the blocked and allowed domains. Entries from adblock-style lists
// ("||example.com^") and the user's own entries also block every subdomain; entries from
// hosts files block only that exact name, as the lists intend.
type Blocklist struct {
	exact  map[string]struct{}
	suffix map[string]struct{}
	allow  map[string]struct{} // allowed, with their subdomains
}

func NewBlocklist() *Blocklist {
	return &Blocklist{
		exact:  map[string]struct{}{},
		suffix: map[string]struct{}{},
		allow:  map[string]struct{}{},
	}
}

// Size is the number of blocked entries.
func (b *Blocklist) Size() int { return len(b.exact) + len(b.suffix) }

func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return d[0] != '.' && d[len(d)-1] != '.'
}

func cleanDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	return d
}

var hostsSkip = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true,
	"ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true,
	"ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true,
}

// AddLine reads one line of a hosts file, an adblock/AdGuard DNS list or a plain domain list.
func (b *Blocklist) AddLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
		return
	}
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	switch {
	case strings.HasPrefix(line, "@@||"):
		rule := line[4:]
		if i := strings.IndexAny(rule, "^$|"); i >= 0 {
			rule = rule[:i]
		}
		if d := cleanDomain(rule); validDomain(d) {
			b.allow[d] = struct{}{}
		}
	case strings.HasPrefix(line, "||"):
		rule := line[2:]
		i := strings.IndexByte(rule, '^')
		if i < 0 {
			return
		}
		rest := rule[i+1:]
		// "||domain^" or "||domain^$important"; rules for other options or paths are skipped.
		if rest != "" && rest != "$important" && rest != "|" {
			return
		}
		if d := cleanDomain(rule[:i]); validDomain(d) && !strings.Contains(d, "*") {
			b.suffix[d] = struct{}{}
		}
	case line[0] == '/' || line[0] == '|' || strings.ContainsAny(line, "$^*"):
		return
	default:
		fields := strings.Fields(line)
		if len(fields) == 1 {
			if d := cleanDomain(fields[0]); validDomain(d) {
				b.exact[d] = struct{}{}
			}
			return
		}
		// hosts: "0.0.0.0 a.com b.com"
		ip := fields[0]
		if !(strings.Contains(ip, ".") || strings.Contains(ip, ":")) {
			return
		}
		for _, f := range fields[1:] {
			d := cleanDomain(f)
			if hostsSkip[d] || !validDomain(d) {
				continue
			}
			b.exact[d] = struct{}{}
		}
	}
}

// AddReader reads a whole list.
func (b *Blocklist) AddReader(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		b.AddLine(sc.Text())
	}
}

// AddFile reads a list file; a missing file is skipped.
func (b *Blocklist) AddFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b.AddReader(f)
	return nil
}

// BlockDomain blocks a domain and its subdomains (the user's own entries).
func (b *Blocklist) BlockDomain(d string) {
	if d = cleanDomain(d); validDomain(d) {
		b.suffix[d] = struct{}{}
	}
}

// AllowDomain allows a domain and its subdomains, even if a list blocks them.
func (b *Blocklist) AllowDomain(d string) {
	if d = cleanDomain(d); validDomain(d) {
		b.allow[d] = struct{}{}
	}
}

// Blocked tells whether a name is blocked.
func (b *Blocklist) Blocked(name string) bool {
	if b == nil || name == "" {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	// Allowed names win.
	for d := name; ; {
		if _, ok := b.allow[d]; ok {
			return false
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	if _, ok := b.exact[name]; ok {
		return true
	}
	for d := name; ; {
		if _, ok := b.suffix[d]; ok {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return false
		}
		d = d[i+1:]
	}
}
