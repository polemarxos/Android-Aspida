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
	bad    map[string]bool     // rules cancelled with $badfilter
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

// Rule options that still make sense when a whole server is blocked by name. Browser lists use
// many more (for parts of pages, file types, single sites): rules with those are skipped.
var serverOptions = map[string]bool{
	"third-party": true, "3p": true, "popup": true, "document": true, "doc": true,
	"all": true, "important": true,
}

// firstParty are sites people open themselves. A "$third-party" rule means "only when embedded in
// another site"; blocking by name can't tell, so such rules are never applied to these names.
var firstParty = map[string]bool{
	"facebook.com": true, "www.facebook.com": true, "m.facebook.com": true, "instagram.com": true, "www.instagram.com": true,
	"twitter.com": true, "x.com": true, "linkedin.com": true, "www.linkedin.com": true, "pinterest.com": true, "www.pinterest.com": true,
	"reddit.com": true, "www.reddit.com": true, "tiktok.com": true, "www.tiktok.com": true, "youtube.com": true, "www.youtube.com": true,
	"google.com": true, "www.google.com": true, "vk.com": true, "tumblr.com": true, "whatsapp.com": true, "web.whatsapp.com": true,
	"telegram.org": true, "t.me": true, "discord.com": true, "twitch.tv": true, "www.twitch.tv": true, "vimeo.com": true,
	"disqus.com": true, "spotify.com": true, "open.spotify.com": true, "amazon.com": true, "www.amazon.com": true,
	"paypal.com": true, "www.paypal.com": true, "github.com": true, "microsoft.com": true, "apple.com": true,
}

// parseRule splits "domain^$opt1,opt2" into the domain and whether every option is usable here.
// thirdParty tells whether the rule applies only to embedded use.
func parseRule(rule string) (domain string, ok, thirdParty bool) {
	i := strings.IndexByte(rule, '^')
	if i < 0 {
		return "", false, false
	}
	rest := rule[i+1:]
	domain = rule[:i]
	if rest == "" || rest == "|" {
		return domain, true, false
	}
	if rest[0] != '$' {
		return "", false, false // a path after the name: only part of a server
	}
	for _, o := range strings.Split(rest[1:], ",") {
		o = strings.TrimSpace(o)
		if !serverOptions[o] {
			return "", false, false
		}
		if o == "third-party" || o == "3p" {
			thirdParty = true
		}
	}
	return domain, true, thirdParty
}

// AddLine reads one line of a hosts file, an adblock/AdGuard/EasyList list or a plain domain list.
func (b *Blocklist) AddLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' || b.bad[line] {
		return
	}
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	switch {
	case strings.HasPrefix(line, "@@||"):
		// An exception: only those that allow a whole server count (not "don't hide page parts").
		d, ok, _ := parseRule(line[4:])
		if !ok {
			return
		}
		if d = cleanDomain(d); validDomain(d) && !strings.Contains(d, "*") {
			b.allow[d] = struct{}{}
		}
	case strings.HasPrefix(line, "||"):
		d, ok, thirdParty := parseRule(line[2:])
		if !ok {
			return
		}
		d = cleanDomain(d)
		if !validDomain(d) || strings.Contains(d, "*") || (thirdParty && firstParty[d]) {
			return
		}
		b.suffix[d] = struct{}{}
	case line[0] == '/' || line[0] == '|' || line[0] == '@' || strings.ContainsAny(line, "$^*#"):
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
	var g listGate
	for sc.Scan() {
		if g.use(sc.Text()) {
			b.AddLine(sc.Text())
		}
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

// extra counts this list's blocked entries that base doesn't already have.
func (b *Blocklist) extra(base *Blocklist) int {
	if b == nil {
		return 0
	}
	n := 0
	for d := range b.exact {
		if b.Blocked(d) && !base.Blocked(d) {
			n++
		}
	}
	for d := range b.suffix {
		if b.Blocked(d) && !base.Blocked(d) {
			n++
		}
	}
	return n
}

// allowed tells whether an exception (or the user) allows this name or a parent of it.
func (b *Blocklist) allowed(name string) bool {
	if b == nil {
		return false
	}
	for d := strings.TrimSuffix(strings.ToLower(name), "."); ; {
		if _, ok := b.allow[d]; ok {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return false
		}
		d = d[i+1:]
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
