package engine

import (
	"encoding/base64"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
)

// modifier: a rule that changes a request or a response instead of blocking it.
//
//	removeparam  take parameters out of the address
//	urlskip      go straight to the address a redirect page carries
//	uritransform change the address with a regular expression
//	csp          add a Content-Security-Policy to a page
//	permissions  add a Permissions-Policy to a page
//	replace      change the text of a response with a regular expression
//	header       block when the response has this header
type modifier struct {
	kind, value string
	prio        int // redirect: the higher wins ("redirect=x:10")
}

// textMatcher is a compiled regular expression: Go's own, or one with look-ahead/behind.
type textMatcher interface {
	MatchString(string) bool
}

type re2 struct{ *regexp2.Regexp }

func (r re2) MatchString(s string) bool {
	ok, _ := r.Regexp.MatchString(s)
	return ok
}

// compileRegex reads a list's regular expression. Go's engine is used when it can; expressions
// with look-ahead or look-behind (JavaScript features) use a second engine.
func compileRegex(expr string) (textMatcher, error) {
	if re, err := regexp.Compile(expr); err == nil {
		return re, nil
	}
	opts := regexp2.RegexOptions(regexp2.ECMAScript)
	if strings.HasPrefix(expr, "(?i)") {
		expr = expr[4:]
		opts |= regexp2.IgnoreCase
	}
	re, err := regexp2.Compile(expr, opts)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = 50 * time.Millisecond //: a bad expression can't hang a page
	return re2{re}, nil
}

// hostMatchesWild: "example.*" matches example.com, www.example.co.uk, …
func hostMatchesWild(host, wild string) bool {
	base := strings.TrimSuffix(wild, ".*")
	for h := host; h != ""; {
		if strings.HasPrefix(h, base+".") {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return false
}

// ipMatches checks ipaddress=: an address, a start of one ("192.168."), /regex/, lan or loopback.
func ipMatches(rule, ip string) bool {
	if ip == "" {
		return false
	}
	switch rule {
	case "lan":
		a := net.ParseIP(ip)
		return a != nil && (a.IsPrivate() || a.IsLinkLocalUnicast())
	case "loopback":
		a := net.ParseIP(ip)
		return a != nil && a.IsLoopback()
	}
	if len(rule) > 2 && rule[0] == '/' && strings.HasSuffix(rule, "/") {
		re, err := compileRegex(rule[1 : len(rule)-1])
		return err == nil && re.MatchString(ip)
	}
	return ip == rule || strings.HasSuffix(rule, ".") && strings.HasPrefix(ip, rule)
}

// Mods gives the rules of one kind that apply to a request, minus those an exception cancels
// ("@@…$csp" cancels all csp rules, "@@…$csp=x" only that one).
func (pf *PageFilter) Mods(q *Request, kind string) []*netRule {
	if pf == nil || pf.mods == nil || q == nil {
		return nil
	}
	for d := strings.ToLower(q.PageHost); d != ""; {
		if pf.allowSite[d] {
			return nil
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	m := pf.mods
	lower := strings.ToLower(q.URL)
	hs := strings.Index(lower, "://")
	if hs < 0 {
		return nil
	}
	hs += 3
	he := hs + strings.IndexAny(lower[hs:], "/?#")
	if he < hs {
		he = len(lower)
	}
	tokens := urlTokens(lower)
	collect := func(index map[string][]*netRule, generic []*netRule) []*netRule {
		var out []*netRule
		seen := map[*netRule]bool{}
		check := func(rules []*netRule) {
			for _, r := range rules {
				if seen[r] || r.mod == nil || r.mod.kind != kind {
					continue
				}
				s := lower
				if r.matchCase {
					s = q.URL
				}
				if r.typeOK(q) && r.matchURL(s, hs, he) && r.siteOK(q) {
					seen[r] = true
					out = append(out, r)
				}
			}
		}
		for _, t := range tokens {
			check(index[t])
		}
		check(generic)
		return out
	}
	hits := collect(m.byToken, m.generic)
	if len(hits) == 0 {
		return nil
	}
	for _, e := range collect(m.allowTk, m.allowG) {
		if e.mod.value == "" {
			return nil
		}
		for i := 0; i < len(hits); i++ {
			if hits[i].mod.value == e.mod.value {
				hits = append(hits[:i], hits[i+1:]...)
				i--
			}
		}
	}
	return hits
}

// RemoveParams takes parameters out of an address, as removeparam rules say.
func RemoveParams(raw string, rules []*netRule) string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	parts := strings.Split(u.RawQuery, "&")
	keep := parts[:0]
	for _, p := range parts {
		name := p
		if i := strings.IndexByte(p, '='); i >= 0 {
			name = p[:i]
		}
		drop := false
		for _, r := range rules {
			v := r.mod.value
			neg := strings.HasPrefix(v, "~")
			v = strings.TrimPrefix(v, "~")
			var hit bool
			switch {
			case v == "":
				hit = true
			case len(v) > 2 && v[0] == '/' && strings.LastIndexByte(v, '/') > 0:
				k := strings.LastIndexByte(v, '/')
				expr := v[1:k]
				if strings.Contains(v[k+1:], "i") {
					expr = "(?i)" + expr
				}
				if re, err := compileRegex(expr); err == nil {
					hit = re.MatchString(p)
				}
			default:
				hit = name == v
			}
			if hit != neg {
				drop = true
				break
			}
		}
		if !drop {
			keep = append(keep, p)
		}
	}
	u.RawQuery = strings.Join(keep, "&")
	return u.String()
}

// URLSkip finds the address a redirect page carries ("urlskip=?url -base64 +https" and the like).
// Returns "" if the steps don't give a web address.
func URLSkip(raw, steps string) string {
	cur := raw
	for _, step := range strings.Fields(steps) {
		switch {
		case strings.HasPrefix(step, "?"):
			u, err := url.Parse(cur)
			if err != nil {
				return ""
			}
			cur = u.Query().Get(step[1:])
		case strings.HasPrefix(step, "&i"):
			u, err := url.Parse(cur)
			if err != nil {
				return ""
			}
			n := 0
			for _, c := range step[2:] {
				n = n*10 + int(c-'0')
			}
			ps := strings.Split(u.RawQuery, "&")
			if n < 1 || n > len(ps) {
				return ""
			}
			v := ps[n-1]
			if i := strings.IndexByte(v, '='); i >= 0 {
				v = v[i+1:]
			}
			cur, _ = url.QueryUnescape(v)
		case len(step) > 2 && step[0] == '/' && strings.LastIndexByte(step, '/') > 0:
			k := strings.LastIndexByte(step, '/')
			re, err := regexp.Compile(step[1:k])
			if err != nil {
				return ""
			}
			m := re.FindStringSubmatch(cur)
			if len(m) < 2 {
				return ""
			}
			cur = m[1]
		case step == "-base64" || step == "-safebase64":
			s := strings.TrimRight(cur, "=")
			var b []byte
			var err error
			if step == "-safebase64" || strings.ContainsAny(s, "-_") {
				b, err = base64.RawURLEncoding.DecodeString(s)
			} else {
				b, err = base64.RawStdEncoding.DecodeString(s)
			}
			if err != nil {
				return ""
			}
			cur = string(b)
		case step == "-uricomponent":
			v, err := url.QueryUnescape(cur)
			if err != nil {
				return ""
			}
			cur = v
		case step == "+https":
			if !strings.Contains(cur, "://") {
				cur = "https://" + strings.TrimPrefix(cur, "//")
			}
		case step == "-blocked":
			// would need uBlock's own check of the result: go on
		default:
			return ""
		}
	}
	if u, err := url.Parse(cur); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return ""
	}
	return cur
}

// splitReplace reads "/regex/replacement/flags" (replace= and uritransform=).
func splitReplace(v string) (textMatcher, *regexp.Regexp, string, bool, bool) {
	if len(v) < 3 || v[0] != '/' {
		return nil, nil, "", false, false
	}
	var parts []string
	cur := strings.Builder{}
	for i := 1; i < len(v); i++ {
		c := v[i]
		if c == '\\' && i+1 < len(v) && v[i+1] == '/' {
			cur.WriteByte('/')
			i++
			continue
		}
		if c == '/' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, cur.String())
	if len(parts) < 2 {
		return nil, nil, "", false, false
	}
	expr, repl, flags := parts[0], parts[1], ""
	if len(parts) > 2 {
		flags = parts[2]
	}
	if strings.Contains(flags, "i") {
		expr = "(?i)" + expr
	}
	if strings.Contains(flags, "s") {
		expr = "(?s)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, nil, "", false, false
	}
	// JavaScript "$1" works in Go as "${1}".
	repl = regexp.MustCompile(`\$(\d+)`).ReplaceAllString(repl, "$${$1}")
	return re, re, repl, strings.Contains(flags, "g"), true
}

// ReplaceText changes a response's text as replace= rules say.
func ReplaceText(body string, rules []*netRule) string {
	for _, r := range rules {
		_, re, repl, global, ok := splitReplace(r.mod.value)
		if !ok {
			continue
		}
		if global {
			body = re.ReplaceAllString(body, repl)
		} else if loc := re.FindStringSubmatchIndex(body); loc != nil {
			var dst []byte
			dst = re.ExpandString(dst, repl, body, loc)
			body = body[:loc[0]] + string(dst) + body[loc[1]:]
		}
	}
	return body
}

// TransformURL changes an address's path and query as uritransform= rules say.
func TransformURL(raw string, rules []*netRule) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	rest := u.RequestURI()
	if u.Fragment != "" {
		rest += "#" + u.Fragment
	}
	changed := false
	for _, r := range rules {
		_, re, repl, global, ok := splitReplace(r.mod.value)
		if !ok {
			continue
		}
		before := rest
		if global {
			rest = re.ReplaceAllString(rest, repl)
		} else if loc := re.FindStringSubmatchIndex(rest); loc != nil {
			var dst []byte
			dst = re.ExpandString(dst, repl, rest, loc)
			rest = rest[:loc[0]] + string(dst) + rest[loc[1]:]
		}
		changed = changed || rest != before
	}
	if !changed {
		return raw
	}
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return u.Scheme + "://" + u.Host + rest
}

// HeaderBlocks tells whether a response header makes a header= rule block it
// ("header=via:1.1 google", "header=x-foo:/regex/", "header=x-foo" for any value).
func HeaderBlocks(h map[string][]string, rules []*netRule) bool {
	for _, r := range rules {
		name, want, _ := strings.Cut(r.mod.value, ":")
		neg := strings.HasPrefix(want, "~")
		want = strings.TrimPrefix(want, "~")
		var vals []string
		for k, v := range h {
			if strings.EqualFold(k, name) {
				vals = append(vals, v...)
			}
		}
		if len(vals) == 0 {
			continue
		}
		if want == "" {
			return true
		}
		hit := false
		for _, v := range vals {
			if len(want) > 2 && want[0] == '/' && strings.HasSuffix(want, "/") {
				if re, err := compileRegex("(?i)" + want[1:len(want)-1]); err == nil && re.MatchString(v) {
					hit = true
				}
			} else if strings.EqualFold(strings.TrimSpace(v), want) {
				hit = true
			}
		}
		if hit != neg {
			return true
		}
	}
	return false
}
