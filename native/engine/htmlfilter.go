package engine

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// HTML filtering ("site$$script[tag-content="ads"]"): elements removed from a page before the
// browser gets it, so their scripts never run. Attribute values match as parts of the text
// (as AdGuard does); tag-content, max-length, min-length and wildcard are special.

type htmlRule struct {
	text  string // the rule (for exceptions)
	tag   string
	attrs [][2]string
	res   []*regexp.Regexp // :contains(/regex/) on the content
}

func parseHTMLRule(body string) *htmlRule {
	r := &htmlRule{text: body}
	i := 0
	for i < len(body) && (body[i] >= 'a' && body[i] <= 'z' || body[i] >= 'A' && body[i] <= 'Z' || body[i] >= '0' && body[i] <= '9' || body[i] == '-') {
		i++
	}
	r.tag = strings.ToLower(body[:i])
	if r.tag == "" {
		return nil
	}
	for i < len(body) {
		// uBlock / AdGuard: ":contains(text)" or ":contains(/regex/)" on the element's content.
		if strings.HasPrefix(body[i:], ":contains(") || strings.HasPrefix(body[i:], ":has-text(") {
			start := i + strings.IndexByte(body[i:], '(') + 1
			depth, j := 1, start
			for ; j < len(body) && depth > 0; j++ {
				switch body[j] {
				case '\\':
					j++
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			if depth != 0 {
				return nil
			}
			arg := body[start : j-1]
			if len(arg) > 1 && arg[0] == '/' && strings.LastIndexByte(arg, '/') > 0 {
				k := strings.LastIndexByte(arg, '/')
				expr, flags := arg[1:k], arg[k+1:]
				if strings.Contains(flags, "i") {
					expr = "(?i)" + expr
				}
				if strings.Contains(flags, "s") {
					expr = "(?s)" + expr
				}
				re, err := regexp.Compile(expr)
				if err != nil {
					return nil
				}
				r.res = append(r.res, re)
			} else {
				r.attrs = append(r.attrs, [2]string{"tag-content", arg})
			}
			i = j
			continue
		}
		if body[i] != '[' {
			return nil
		}
		j := strings.IndexByte(body[i:], '=')
		if j < 0 {
			return nil
		}
		name := strings.ToLower(strings.TrimSpace(body[i+1 : i+j]))
		k := i + j + 1
		if k >= len(body) || body[k] != '"' {
			return nil
		}
		var v strings.Builder
		k++
		for ; k < len(body); k++ {
			if body[k] == '"' {
				if k+1 < len(body) && body[k+1] == '"' { // "" is a quote inside the value
					v.WriteByte('"')
					k++
					continue
				}
				break
			}
			v.WriteByte(body[k])
		}
		if k+1 >= len(body) || body[k+1] != ']' {
			return nil
		}
		r.attrs = append(r.attrs, [2]string{name, v.String()})
		i = k + 2
	}
	return r
}

// rawText tags end at their closing tag whatever they contain.
var rawTextTags = map[string]bool{"script": true, "style": true, "textarea": true, "title": true, "noscript": true, "template": true, "xmp": true}

// globMatch: "*" stands for anything; otherwise the pattern is a part of s.
func globMatch(s, pat string) bool {
	if !strings.Contains(pat, "*") {
		return strings.Contains(s, pat)
	}
	parts := strings.Split(pat, "*")
	for _, p := range parts {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return true
}

// parseTagAttrs reads the attributes of an opening tag (without "<tag" and ">").
func parseTagAttrs(s string) map[string]string {
	attrs := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '/') {
			i++
		}
		j := i
		for j < len(s) && s[j] != '=' && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '>' && s[j] != '/' {
			j++
		}
		if j == i {
			i++
			continue
		}
		name := strings.ToLower(s[i:j])
		val := ""
		if j < len(s) && s[j] == '=' {
			j++
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				q := s[j]
				e := strings.IndexByte(s[j+1:], q)
				if e < 0 {
					val = s[j+1:]
					j = len(s)
				} else {
					val = s[j+1 : j+1+e]
					j = j + 2 + e
				}
			} else {
				e := j
				for e < len(s) && s[e] != ' ' && s[e] != '\t' && s[e] != '\n' {
					e++
				}
				val = s[j:e]
				j = e
			}
		}
		attrs[name] = val
		i = j
	}
	return attrs
}

// tagEnd finds the '>' that ends an opening tag starting at i (quotes respected).
func tagEnd(b []byte, i int) int {
	var q byte
	for ; i < len(b); i++ {
		c := b[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '>':
			return i
		}
	}
	return -1
}

func (r *htmlRule) matches(attrs map[string]string, inner []byte, whole []byte) bool {
	for _, re := range r.res {
		if !re.Match(inner) {
			return false
		}
	}
	for _, a := range r.attrs {
		switch a[0] {
		case "tag-content":
			if !globMatch(string(inner), a[1]) {
				return false
			}
		case "max-length":
			n, err := strconv.Atoi(a[1])
			if err != nil || len(inner) > n {
				return false
			}
		case "min-length":
			n, err := strconv.Atoi(a[1])
			if err != nil || len(inner) < n {
				return false
			}
		case "wildcard":
			if !globMatch(string(whole), a[1]) {
				return false
			}
		default:
			v, ok := attrs[a[0]]
			if !ok || !globMatch(v, a[1]) {
				return false
			}
		}
	}
	return true
}

// filterHTML removes the elements the rules match. It returns the page and how many it removed.
func filterHTML(body []byte, rules []*htmlRule) ([]byte, int) {
	if len(rules) == 0 {
		return body, 0
	}
	byTag := map[string][]*htmlRule{}
	for _, r := range rules {
		byTag[r.tag] = append(byTag[r.tag], r)
	}
	removed := 0
	for tag, rs := range byTag {
		lower := bytes.ToLower(body)
		open := []byte("<" + tag)
		closeTag := []byte("</" + tag)
		var out []byte
		last := 0
		for i := 0; ; {
			j := bytes.Index(lower[i:], open)
			if j < 0 {
				break
			}
			start := i + j
			after := start + len(open)
			if after >= len(lower) || !(lower[after] == ' ' || lower[after] == '>' || lower[after] == '\t' || lower[after] == '\n' || lower[after] == '\r' || lower[after] == '/') {
				i = after
				continue
			}
			gt := tagEnd(body, after)
			if gt < 0 {
				break
			}
			attrs := parseTagAttrs(string(body[after:gt]))
			// Find the matching closing tag (nested same tags counted, except raw-text tags).
			end, innerEnd := gt+1, gt+1
			if body[gt-1] != '/' {
				depth := 1
				for k := gt + 1; ; {
					c := bytes.Index(lower[k:], closeTag)
					if c < 0 {
						end, innerEnd = -1, -1
						break
					}
					c += k
					if !rawTextTags[tag] {
						for {
							o := bytes.Index(lower[k:c], open)
							if o < 0 {
								break
							}
							depth++
							k += o + len(open)
						}
					}
					depth--
					if depth == 0 || rawTextTags[tag] {
						innerEnd = c
						if e := bytes.IndexByte(lower[c:], '>'); e >= 0 {
							end = c + e + 1
						} else {
							end = len(lower)
						}
						break
					}
					k = c + len(closeTag)
				}
			}
			if end < 0 {
				i = gt + 1
				continue
			}
			inner, whole := body[gt+1:innerEnd], body[start:end]
			hit := false
			for _, r := range rs {
				if r.matches(attrs, inner, whole) {
					hit = true
					break
				}
			}
			if hit {
				out = append(out, body[last:start]...)
				last = end
				removed++
			}
			i = end
		}
		if last > 0 {
			out = append(out, body[last:]...)
			body = out
		}
	}
	return body, removed
}

// addHTMLRule stores a "$$" / "$@$" rule.
func (pf *PageFilter) addHTMLRule(domains, body string, exception bool) {
	r := parseHTMLRule(body)
	if r == nil {
		pf.skip("HTML filtering: not understood")
		return
	}
	ds := splitDomains(domains)
	if exception {
		for _, d := range ds {
			if pf.htmlExcept[d] == nil {
				pf.htmlExcept[d] = map[string]bool{}
			}
			pf.htmlExcept[d][r.text] = true
		}
		return
	}
	pf.HTMLRules++
	if len(ds) == 0 {
		pf.htmlAlways = append(pf.htmlAlways, r)
		return
	}
	for _, d := range ds {
		if strings.HasPrefix(d, "~") {
			if pf.htmlExcept[d[1:]] == nil {
				pf.htmlExcept[d[1:]] = map[string]bool{}
			}
			pf.htmlExcept[d[1:]][r.text] = true
			continue
		}
		pf.htmlSite[d] = append(pf.htmlSite[d], r)
	}
}

// HTMLRules gives the HTML filtering rules for a site.
func (pf *PageFilter) htmlRulesFor(host string) []*htmlRule {
	if pf == nil {
		return nil
	}
	host = strings.ToLower(host)
	parents := hostParents(host)
	except := map[string]bool{}
	for _, d := range parents {
		if pf.noCosmetic[d] || pf.noScripts[d] {
			return nil
		}
		for t := range pf.htmlExcept[d] {
			except[t] = true
		}
	}
	var out []*htmlRule
	for _, d := range append(parents, wildcardNames(host)...) {
		for _, r := range pf.htmlSite[d] {
			if !except[r.text] {
				out = append(out, r)
			}
		}
	}
	for _, r := range pf.htmlAlways {
		if !except[r.text] {
			out = append(out, r)
		}
	}
	return out
}
