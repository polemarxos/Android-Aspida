package engine

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"sync/atomic"

	"golang.org/x/net/publicsuffix"
)

// PageFilter holds the rules that work inside pages, used by HTTPS filtering: requests blocked by
// address (EasyList / AdGuard "network" rules with paths, file types and sites) and page parts
// hidden with CSS (element hiding). Server-name rules are in Blocklist.
type PageFilter struct {
	// Pop-up rules with an address pattern, also checked in the page itself (so ad tabs are
	// never opened: a page can't close a tab it opened through a link).
	popJS []popRule
	// Page scripts: by site, for every site, exceptions by site, sites with none.
	scriptSite   map[string][]string
	scriptAlways []string
	scriptExcept map[string]map[string]bool
	noScripts    map[string]bool
	Scriptlets   int // page scripts in use

	// HTML filtering ($$)
	htmlSite   map[string][]*htmlRule
	htmlAlways []*htmlRule
	htmlExcept map[string]map[string]bool
	HTMLRules  int

	Skipped map[string]int  // audit only: rules not used, by reason
	bad     map[string]bool // rules cancelled with $badfilter

	byToken map[string][]*netRule // rules indexed by a word their address must contain
	generic []*netRule            // rules without such a word (checked for every request)
	allowTk map[string][]*netRule // exceptions, the same way
	allowG  []*netRule
	// "server.com$image"-style rules (only file types): a lot of them (e-mail tracking pixels),
	// so they are kept compactly by server name.
	hostTypes map[string]uint16

	noCosmetic map[string]bool // $elemhide / $document exceptions: page left as it is
	allowSite  map[string]bool // $document exceptions: nothing blocked on that site
	noGeneric  map[string]bool // $generichide: only site rules

	hideSite      map[string][]string // domain → selectors
	hideSiteNot   map[string][]string // ~domain on a site rule: rules that skip that domain
	hideByKey     map[string][]string // class or id → generic selectors that need it
	hideAlways    []string            // generic selectors without a class or id
	hideException map[string]map[string]bool
	genericExcept map[string]bool     // #@#selector for every site
	cssSite       map[string][]string // #$# CSS injection, per site

	Rules, Hides int
}

// The request types of network rules.
const (
	tScript = 1 << iota
	tImage
	tStyle
	tXHR
	tMedia
	tFrame
	tFont
	tObject
	tPing
	tWebsocket
	tOther
	tDocument
	tAllTypes = tDocument<<1 - 1
	// tPopup: a new tab or window a site opens ($popup rules only; not part of tAllTypes).
	tPopup = tDocument << 1
)

var typeNames = map[string]int{
	"script": tScript, "image": tImage, "stylesheet": tStyle, "css": tStyle,
	"xmlhttprequest": tXHR, "xhr": tXHR, "media": tMedia, "subdocument": tFrame, "frame": tFrame,
	"font": tFont, "object": tObject, "object-subrequest": tObject, "ping": tPing, "beacon": tPing,
	"websocket": tWebsocket, "other": tOther, "document": tDocument, "doc": tDocument,
}

type netRule struct {
	parts       []string // the pattern split at '*'
	hostAnchor  bool     // "||": starts at the beginning of a (sub)domain
	startAnchor bool     // "|" at the start
	endAnchor   bool     // "|" at the end
	matchCase   bool
	types       int // 0: every type except whole pages
	thirdParty  int8
	domains     []string // only on these sites (domain=)
	notDomains  []string
	domSet      map[string]bool // the same as sets, for quick checks
	notSet      map[string]bool
	important   bool
	re          *regexp.Regexp // "/regular expression/" rules
	denyAllow   []string       // denyallow=: never for requests to these servers
}

// Request describes one request seen by HTTPS filtering.
type Request struct {
	URL        string // full address
	Host       string
	Type       int
	ThirdParty bool
	PageHost   string // the site the request is for (the page's host)

	pageNames []string // PageHost, its parent domains and "name.*"
}

// names returns the page's host, its parents and its "example.*" form (worked out once).
func (q *Request) names() []string {
	if q.pageNames == nil {
		h := strings.ToLower(q.PageHost)
		for d := h; d != ""; {
			q.pageNames = append(q.pageNames, d)
			i := strings.IndexByte(d, '.')
			if i < 0 {
				break
			}
			d = d[i+1:]
		}
		q.pageNames = append(q.pageNames, wildcardNames(h)...)
		if q.pageNames == nil {
			q.pageNames = []string{}
		}
	}
	return q.pageNames
}

var pageFilter atomic.Pointer[PageFilter]

func NewPageFilter() *PageFilter {
	return &PageFilter{
		byToken: map[string][]*netRule{}, allowTk: map[string][]*netRule{}, hostTypes: map[string]uint16{},
		noCosmetic: map[string]bool{}, noGeneric: map[string]bool{}, allowSite: map[string]bool{},
		scriptSite: map[string][]string{}, scriptExcept: map[string]map[string]bool{}, noScripts: map[string]bool{},
		htmlSite: map[string][]*htmlRule{}, htmlExcept: map[string]map[string]bool{},
		hideSite: map[string][]string{}, hideSiteNot: map[string][]string{}, hideByKey: map[string][]string{},
		hideException: map[string]map[string]bool{}, genericExcept: map[string]bool{}, cssSite: map[string][]string{},
	}
}

// AddFile reads a list file for page rules; a missing file is skipped.
func (pf *PageFilter) AddFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	pf.AddReader(f)
	return nil
}

func (pf *PageFilter) AddReader(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var g listGate
	for sc.Scan() {
		if g.use(sc.Text()) {
			pf.AddLine(sc.Text())
		}
	}
}

// Element hiding rules that need script support (procedural, uBO/ABP/AdGuard extensions):
// browsers can't use them as plain CSS.
var proceduralMarks = []string{
	":has-text(", ":-abp-", ":matches-css", ":xpath(", ":upward(", ":remove(", ":style(",
	":min-text-length(", ":watch-attr(", ":matches-path(", ":others(", ":if(", ":if-not(",
	":nth-ancestor(", ":contains(", ":matches-attr(", ":matches-prop(", ":remove-attr(",
	":remove-class(", ":-ext-", "+js(", ":matches-media(", ":shadow(",
}

// AddLine reads one rule.
// skip counts a rule that isn't used (only when Skipped is set: the audit test).
func (pf *PageFilter) skip(why string) {
	if pf.Skipped != nil {
		pf.Skipped[why]++
	}
}

func (pf *PageFilter) AddLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '!' || line[0] == '[' || strings.HasPrefix(line, "# ") || line == "#" {
		return
	}
	if pf.bad[line] {
		pf.skip("cancelled by $badfilter")
		return
	}
	// Cosmetic rules: domains##selector, domains#@#selector, domains#$#css { … }, …
	if pf.addCosmetic(line) {
		return
	}
	pf.addNetwork(line)
}

func (pf *PageFilter) addCosmetic(line string) bool {
	// The first separator in the line decides (a longer one wins at the same place).
	sep, i := "", -1
	for _, x := range []string{"#@$?#", "#@$#", "#@%#", "#@?#", "#$?#", "#$#", "#@#", "#?#", "#%#", "##", "$@$", "$$"} {
		if j := strings.Index(line, x); j >= 0 && (i < 0 || j < i) {
			sep, i = x, j
		}
	}
	if sep == "" {
		return false
	}
	domains, body := line[:i], strings.TrimSpace(line[i+len(sep):])
	if body == "" {
		return true
	}
	switch sep {
	case "#?#", "#@?#":
		// Extended CSS: those that only use :has(), :is(), :not() are plain CSS for today's
		// browsers, so they work as normal hiding rules; the rest run in the page.
		if procedural(body) {
			if sel, decl, ok := uboStyle(body); ok {
				pf.addProcedural(domains, sel, "style", decl, sep == "#@?#")
			} else if strings.HasSuffix(body, ":remove()") {
				pf.addProcedural(domains, strings.TrimSuffix(body, ":remove()"), "remove", "", sep == "#@?#")
			} else {
				pf.addProcedural(domains, body, "hide", "", sep == "#@?#")
			}
			return true
		}
		if bracesOutside(body) {
			pf.skip("hide: advanced (" + sep + ")")
			return true
		}
		if sep == "#?#" {
			sep = "##"
		} else {
			sep = "#@#"
		}
	case "#$?#", "#@$?#":
		// "selector { declarations }" with an advanced selector, or "{ remove: true; }".
		i := strings.LastIndex(body, "{")
		if i <= 0 || !strings.HasSuffix(body, "}") {
			pf.skip("hide: advanced (" + sep + ")")
			return true
		}
		sel, decl := strings.TrimSpace(body[:i]), strings.TrimSpace(body[i+1:len(body)-1])
		action := "style"
		if strings.Contains(decl, "remove:") {
			action, decl = "remove", ""
		}
		if !procedural(sel) && action == "style" && sep == "#$?#" {
			return pf.addCosmetic(domains + "#$#" + sel + " { " + decl + " }")
		}
		pf.addProcedural(domains, sel, action, decl, sep == "#@$?#")
		return true
	case "#%#", "#@%#":
		pf.addScriptlet(domains, body, sep == "#@%#", false)
		return true
	case "$$", "$@$":
		pf.addHTMLRule(domains, body, sep == "$@$")
		return true
	}
	switch sep {
	case "##", "#@#":
	case "#$#":
		// AdGuard CSS injection: "selector { declarations }" (only plain ones).
		if !strings.Contains(body, "{") || strings.Contains(body, "remove:") || procedural(body) || domains == "" {
			pf.skip("CSS injection: generic or advanced")
			return true
		}
		for _, d := range splitDomains(domains) {
			if !strings.HasPrefix(d, "~") {
				pf.cssSite[d] = append(pf.cssSite[d], body)
			}
		}
		pf.Hides++
		return true
	default:
		return true // scripts, extended CSS, HTML filtering: not supported here
	}
	if strings.HasPrefix(body, "+js(") {
		pf.addScriptlet(domains, body, sep == "#@#", true)
		return true
	}
	// uBlock: "selector:style(declarations)" is CSS injection, "selector:remove()" is hiding.
	if sel, decl, ok := uboStyle(body); ok && procedural(sel) && !strings.Contains(decl, "url(") {
		pf.addProcedural(domains, sel, "style", decl, sep == "#@#")
		return true
	}
	if strings.HasSuffix(body, ":remove()") && procedural(strings.TrimSuffix(body, ":remove()")) {
		pf.addProcedural(domains, strings.TrimSuffix(body, ":remove()"), "remove", "", sep == "#@#")
		return true
	}
	if sel, decl, ok := uboStyle(body); ok {
		if sep == "#@#" || domains == "" || sel == "" || procedural(sel) || strings.ContainsAny(sel+decl, "{}") || strings.Contains(decl, "url(") {
			pf.skip("CSS injection: generic or advanced")
			return true
		}
		return pf.addCosmetic(domains + "#$#" + sel + " { " + decl + " }")
	}
	if strings.HasSuffix(body, ":remove()") {
		if sel := strings.TrimSuffix(body, ":remove()"); sel != "" && !procedural(sel) {
			body = sel
		}
	}
	// "##selector { declarations }": CSS for a site, written like a hiding rule.
	if i := strings.IndexByte(body, '{'); i > 0 && strings.HasSuffix(body, "}") && sep == "##" && domains != "" &&
		!procedural(body[:i]) && !strings.Contains(body, "url(") && strings.Count(body, "{") == 1 {
		return pf.addCosmetic(domains + "#$#" + strings.TrimSpace(body[:i]) + " " + body[i:])
	}
	if procedural(body) {
		pf.addProcedural(domains, body, "hide", "", sep == "#@#")
		return true
	}
	if bracesOutside(body) {
		pf.skip("hide: advanced (in ##)")
		return true
	}
	if sep == "#@#" {
		if domains == "" {
			pf.genericExcept[body] = true
			return true
		}
		for _, d := range splitDomains(domains) {
			d = strings.TrimPrefix(d, "~")
			if pf.hideException[d] == nil {
				pf.hideException[d] = map[string]bool{}
			}
			pf.hideException[d][body] = true
		}
		return true
	}
	pf.Hides++
	if domains == "" {
		if k := selectorKey(body); k != "" {
			pf.hideByKey[k] = append(pf.hideByKey[k], body)
		} else {
			pf.hideAlways = append(pf.hideAlways, body)
		}
		return true
	}
	ds := splitDomains(domains)
	onlyNot := true
	for _, d := range ds {
		if !strings.HasPrefix(d, "~") {
			onlyNot = false
			pf.hideSite[d] = append(pf.hideSite[d], body)
		}
	}
	if onlyNot {
		// "~a.com##.ad": everywhere except a.com — a generic rule with an exception.
		if k := selectorKey(body); k != "" {
			pf.hideByKey[k] = append(pf.hideByKey[k], body)
		} else {
			pf.hideAlways = append(pf.hideAlways, body)
		}
		for _, d := range ds {
			pf.hideSiteNot[strings.TrimPrefix(d, "~")] = append(pf.hideSiteNot[strings.TrimPrefix(d, "~")], body)
		}
	}
	return true
}

func procedural(s string) bool {
	for _, m := range proceduralMarks {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func splitDomains(s string) []string {
	var out []string
	for _, d := range strings.Split(s, ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// selectorKey picks the class or id a generic selector needs (".ad-box", "#banner", "div.ad"):
// such a rule only goes into pages that mention that word. "" if the selector has none.
func selectorKey(sel string) string {
	if strings.ContainsAny(sel, ",") {
		return ""
	}
	// The last compound selector decides what gets hidden; its class or id must be on the page.
	s := sel
	if i := strings.LastIndexAny(s, " >+~"); i >= 0 {
		s = s[i+1:]
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '.' || s[i] == '#' {
			j := i + 1
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			if j > i+1 {
				return s[i+1 : j]
			}
		}
		if s[i] == '[' || s[i] == ':' {
			break
		}
	}
	return ""
}

func isIdentChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// ---- network rules ----

func (pf *PageFilter) addNetwork(line string) {
	exception := strings.HasPrefix(line, "@@")
	if exception {
		line = line[2:]
	}
	pattern, options := line, ""
	if i := strings.LastIndex(line, "$"); i >= 0 && !(strings.HasPrefix(line, "/") && strings.HasSuffix(line, "/")) {
		pattern, options = line[:i], line[i+1:]
	}
	isRe := len(pattern) > 2 && pattern[0] == '/' && strings.HasSuffix(pattern, "/")
	r := &netRule{}
	var site string
	popup := false
	if options != "" {
		for _, o := range strings.Split(options, ",") {
			o = strings.TrimSpace(o)
			neg := strings.HasPrefix(o, "~")
			name := strings.TrimPrefix(o, "~")
			val := ""
			if i := strings.IndexByte(name, '='); i >= 0 {
				name, val = name[:i], name[i+1:]
			}
			if t, ok := typeNames[name]; ok {
				if neg {
					if r.types == 0 {
						r.types = tAllTypes &^ tDocument
					}
					r.types &^= t
				} else {
					r.types |= t
				}
				continue
			}
			switch name {
			case "third-party", "3p":
				if neg {
					r.thirdParty = -1
				} else {
					r.thirdParty = 1
				}
			case "first-party", "1p":
				if neg {
					r.thirdParty = 1
				} else {
					r.thirdParty = -1
				}
			case "domain", "from":
				for _, d := range strings.Split(val, "|") {
					d = strings.ToLower(strings.TrimSpace(d))
					if strings.HasPrefix(d, "~") {
						r.notDomains = append(r.notDomains, d[1:])
					} else if d != "" {
						r.domains = append(r.domains, d)
					}
				}
			case "match-case":
				r.matchCase = true
			case "important":
				r.important = true
			case "all":
				r.types = tAllTypes
			case "popup", "popunder":
				popup = true
			case "denyallow":
				for _, d := range strings.Split(strings.ToLower(val), "|") {
					if d = strings.TrimSpace(d); d != "" {
						r.denyAllow = append(r.denyAllow, d)
					}
				}
			case "redirect", "redirect-rule", "rewrite", "empty", "mp4", "inline-script", "inline-font":
				// Blocked either way.
			case "elemhide", "ehide", "generichide", "ghide", "specifichide", "shide", "content", "jsinject", "extension", "urlblock", "genericblock", "stealth", "network":
				if !exception {
					pf.skip("network: option " + name)
					return
				}
				site = name
			case "document", "doc":
				r.types |= tDocument
			default:
				// removeparam, csp, replace, cookie, header, badfilter, denyallow, … : these change
				// requests rather than block them. Skipping is safer than blocking wrongly.
				pf.skip("network: option " + name)
				return
			}
		}
	}
	if popup {
		// Pop-up rules apply only to new tabs a site opens (never to the page's own files:
		// read as a rule for every request, "|http*://*?$popup,third-party,domain=…" once
		// blocked a whole site's style sheets and scripts).
		if !exception && !isRe && !strings.HasPrefix(pattern, "||") && longestLiteral(pattern) < 5 {
			pf.skip("network: pop-up rule too broad")
			return
		}
		r.types |= tPopup
		if !exception {
			pf.addPopupJS(pattern, isRe, r)
		}
	}
	if isRe {
		expr := pattern[1 : len(pattern)-1]
		if !r.matchCase {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			pf.skip("network: regular expression this engine can't read")
			return
		}
		r.re = re
		r.parts = []string{"x"}
		pf.Rules++
		if exception {
			pf.allowG = append(pf.allowG, r)
		} else {
			pf.generic = append(pf.generic, r)
		}
		return
	}
	// Exceptions that switch features off for a whole site.
	if exception {
		// Only whole-site exceptions switch features off for a site.
		d := siteOfPattern(strings.ToLower(pattern))
		if d == "" && pattern == "" && len(r.domains) > 0 {
			d = r.domains[0]
		}
		switch site {
		case "elemhide", "ehide":
			if d != "" {
				pf.noCosmetic[d] = true
			}
			return
		case "generichide", "ghide":
			if d != "" {
				pf.noGeneric[d] = true
			}
			return
		case "jsinject", "content":
			if d != "" {
				pf.noScripts[d] = true
			}
			return
		case "":
		default:
			return // specifichide, extension, …: nothing to switch off here
		}
		if r.types&tDocument != 0 && d != "" {
			// @@||site^$document: the whole site is left alone.
			pf.noCosmetic[d] = true
			pf.allowSite[d] = true
		}
	}
	if strings.HasPrefix(pattern, "||") {
		r.hostAnchor = true
		pattern = pattern[2:]
	} else if strings.HasPrefix(pattern, "|") {
		r.startAnchor = true
		pattern = pattern[1:]
	}
	if strings.HasSuffix(pattern, "|") {
		r.endAnchor = true
		pattern = pattern[:len(pattern)-1]
	}
	if !r.matchCase {
		pattern = strings.ToLower(pattern)
	}
	pattern = strings.Trim(pattern, "*")
	if !exception && !r.startAnchor && !r.endAnchor && r.types != 0 && r.types&tDocument == 0 && r.thirdParty == 0 &&
		len(r.domains) == 0 && len(r.notDomains) == 0 && !r.important && !r.matchCase {
		if d := strings.TrimSuffix(pattern, "^"); validDomain(d) && !strings.ContainsAny(d, "*^/") {
			pf.hostTypes[d] |= uint16(r.types)
			pf.Rules++
			return
		}
	}
	// "||server.com^" with nothing else is already blocked by name (DNS and server name), so
	// the browser never reaches it: no need to keep it here too (the big lists are mostly these).
	if !exception && r.hostAnchor && options == "" && !strings.ContainsAny(strings.TrimSuffix(pattern, "^"), "/^*|?=") {
		pf.skip("network: whole server (done by DNS and server name instead)")
		return
	}
	if pattern == "" && len(r.domains) == 0 {
		pf.skip("network: would match everything")
		return // would match everything
	}
	if len(pattern) < 3 && !r.hostAnchor && len(r.domains) == 0 {
		pf.skip("network: too short")
		return
	}
	r.parts = strings.Split(pattern, "*")
	if len(r.domains) > 0 {
		r.domSet = map[string]bool{}
		for _, d := range r.domains {
			r.domSet[d] = true
		}
	}
	if len(r.notDomains) > 0 {
		r.notSet = map[string]bool{}
		for _, d := range r.notDomains {
			r.notSet[d] = true
		}
	}
	tok := bestToken(pattern, r.hostAnchor || r.startAnchor)
	pf.Rules++
	if exception {
		if tok == "" {
			pf.allowG = append(pf.allowG, r)
		} else {
			pf.allowTk[tok] = append(pf.allowTk[tok], r)
		}
		return
	}
	if tok == "" {
		pf.generic = append(pf.generic, r)
	} else {
		pf.byToken[tok] = append(pf.byToken[tok], r)
	}
}

// siteOfPattern gives the site of a whole-site pattern ("||site^", "||site", "||site/", "||site^|")
// and "" for anything narrower (a path, a wildcard): "@@||google.com/recaptcha/$document" is only
// about that page, not all of google.com.
func siteOfPattern(p string) string {
	d := hostOfPattern(p)
	if d == "" {
		return ""
	}
	rest := strings.TrimPrefix(p[2:], d)
	if len(rest) > len(p) {
		return ""
	}
	switch strings.ToLower(rest) {
	case "", "^", "/", "^|", "|":
		return d
	}
	return ""
}

func hostOfPattern(p string) string {
	if !strings.HasPrefix(p, "||") {
		return ""
	}
	p = p[2:]
	end := strings.IndexAny(p, "^/*|:")
	if end >= 0 {
		p = p[:end]
	}
	p = strings.ToLower(p)
	if !validDomain(p) {
		return ""
	}
	return p
}

func isTokenChar(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '%' }

// Words too common to narrow anything down.
var badTokens = map[string]bool{"com": true, "www": true, "http": true, "https": true, "js": true, "net": true, "org": true, "html": true, "php": true, "jpg": true, "png": true, "gif": true}

// bestToken picks the longest word of a pattern that is sure to be a whole word of a matching
// address: bounded by separators, not by '*' or an unanchored start.
func bestToken(p string, anchored bool) string {
	best := ""
	for i := 0; i < len(p); {
		if !isTokenChar(p[i]) {
			i++
			continue
		}
		j := i
		for j < len(p) && isTokenChar(p[j]) {
			j++
		}
		okStart := i > 0 && p[i-1] != '*' || i == 0 && anchored
		okEnd := j < len(p) && p[j] != '*'
		if okStart && okEnd && j-i > len(best) && !badTokens[p[i:j]] {
			best = p[i:j]
		}
		i = j
	}
	if len(best) < 2 {
		return ""
	}
	return best
}

func isSeparator(c byte) bool {
	return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '%')
}

// matchPart checks whether part matches s at position i; it returns the end, or -1.
func matchPart(s string, i int, part string) int {
	for k := 0; k < len(part); k++ {
		c := part[k]
		if c == '^' {
			if i == len(s) {
				// "^" also matches the end of the address — only as the last character.
				if k == len(part)-1 {
					return i
				}
				return -1
			}
			if !isSeparator(s[i]) {
				return -1
			}
			i++
			continue
		}
		if i >= len(s) || s[i] != c {
			return -1
		}
		i++
	}
	return i
}

// findPart finds part in s at or after i; it returns its start and end.
func findPart(s string, i int, part string) (int, int) {
	if part == "" {
		return i, i
	}
	for ; i <= len(s); i++ {
		if part[0] != '^' && (i >= len(s) || s[i] != part[0]) {
			continue
		}
		if e := matchPart(s, i, part); e >= 0 {
			return i, e
		}
	}
	return -1, -1
}

func (r *netRule) matchFrom(s string, start int) bool {
	e := matchPart(s, start, r.parts[0])
	if e < 0 {
		return false
	}
	return r.matchRest(s, e, 1)
}

func (r *netRule) matchRest(s string, i, k int) bool {
	for ; k < len(r.parts); k++ {
		_, e := findPart(s, i, r.parts[k])
		if e < 0 {
			return false
		}
		if k == len(r.parts)-1 && r.endAnchor && e != len(s) {
			// The last part must end at the end: look for a later occurrence.
			for st := e - len(r.parts[k]) + 1; st <= len(s); st++ {
				if s2, e2 := findPart(s, st, r.parts[k]); s2 >= 0 && e2 == len(s) {
					return true
				} else if s2 < 0 {
					return false
				}
			}
			return false
		}
		i = e
	}
	if r.endAnchor && len(r.parts) == 1 {
		return i == len(s)
	}
	return true
}

func (r *netRule) matchURL(u string, hostStart, hostEnd int) bool {
	if r.re != nil {
		return r.re.MatchString(u)
	}
	if len(r.parts) == 1 && r.parts[0] == "" {
		return true // only domain= decides
	}
	switch {
	case r.hostAnchor:
		for i := hostStart; i < hostEnd; i++ {
			if i == hostStart || u[i-1] == '.' {
				if r.matchFrom(u, i) && (!r.endAnchor || len(r.parts) > 1 || matchPart(u, i, r.parts[0]) == len(u)) {
					return true
				}
			}
		}
		return false
	case r.startAnchor:
		return r.matchFrom(u, 0) && (!r.endAnchor || len(r.parts) > 1 || matchPart(u, 0, r.parts[0]) == len(u))
	default:
		for i := 0; i <= len(u); {
			st, e := findPart(u, i, r.parts[0])
			if st < 0 {
				return false
			}
			if r.matchRest(u, e, 1) && (!r.endAnchor || len(r.parts) > 1 || e == len(u)) {
				return true
			}
			i = st + 1
		}
		return false
	}
}

func publicSuffix(h string) string {
	s, _ := publicsuffix.PublicSuffix(h)
	return s
}

// typeOK checks the cheap conditions: request type and first/third party.
func (r *netRule) typeOK(q *Request) bool {
	if r.types == 0 {
		if q.Type == tDocument || q.Type == tPopup {
			return false
		}
	} else if r.types&q.Type == 0 {
		return false
	}
	if len(r.denyAllow) > 0 {
		h := strings.ToLower(q.Host)
		for _, d := range r.denyAllow {
			if h == d || strings.HasSuffix(h, "."+d) {
				return false
			}
		}
	}
	return !(r.thirdParty == 1 && !q.ThirdParty || r.thirdParty == -1 && q.ThirdParty)
}

func anyIn(names []string, set map[string]bool) bool {
	for _, n := range names {
		if set[n] {
			return true
		}
	}
	return false
}

// siteOK checks domain=.
func (r *netRule) siteOK(q *Request) bool {
	if r.domSet != nil && !anyIn(q.names(), r.domSet) {
		return false
	}
	return r.notSet == nil || !anyIn(q.names(), r.notSet)
}

// Blocked tells whether a request should be stopped.
func (pf *PageFilter) Blocked(q *Request) bool {
	if pf == nil || q == nil {
		return false
	}
	for d := strings.ToLower(q.PageHost); d != ""; {
		if pf.allowSite[d] {
			return false
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	lower := strings.ToLower(q.URL)
	hs := strings.Index(lower, "://")
	if hs < 0 {
		return false
	}
	hs += 3
	he := hs + strings.IndexAny(lower[hs:], "/?#")
	if he < hs {
		he = len(lower)
	}
	tokens := urlTokens(lower)
	if len(pf.hostTypes) > 0 {
		for d := lower[hs:he]; d != ""; {
			if t := pf.hostTypes[d]; int(t)&q.Type != 0 {
				// Still subject to exceptions below.
				return pf.notExcepted(q, lower, tokens, hs, he)
			}
			i := strings.IndexByte(d, '.')
			if i < 0 {
				break
			}
			d = d[i+1:]
		}
	}
	check := func(rules []*netRule) (hit, important bool) {
		for _, r := range rules {
			s := lower
			if r.matchCase {
				s = q.URL
			}
			if r.typeOK(q) && r.matchURL(s, hs, he) && r.siteOK(q) {
				if r.important {
					return true, true
				}
				hit = true
			}
		}
		return hit, false
	}
	blocked, important := false, false
	for _, t := range tokens {
		if h, imp := check(pf.byToken[t]); h {
			blocked = true
			if imp {
				important = true
				break
			}
		}
	}
	if !blocked {
		blocked, important = check(pf.generic)
	}
	if !blocked {
		return false
	}
	if important {
		return true
	}
	return pf.notExcepted(q, lower, tokens, hs, he)
}

// notExcepted tells whether no exception rule allows a request a rule blocks.
func (pf *PageFilter) notExcepted(q *Request, lower string, tokens []string, hs, he int) bool {
	check := func(rules []*netRule) bool {
		for _, r := range rules {
			s := lower
			if r.matchCase {
				s = q.URL
			}
			if r.typeOK(q) && r.matchURL(s, hs, he) && r.siteOK(q) {
				return true
			}
		}
		return false
	}
	for _, t := range tokens {
		if check(pf.allowTk[t]) {
			return false
		}
	}
	return !check(pf.allowG)
}

func urlTokens(s string) []string {
	seen := map[string]bool{}
	var out []string
	for i := 0; i < len(s); {
		if !isTokenChar(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isTokenChar(s[j]) {
			j++
		}
		t := s[i:j]
		if len(t) >= 2 && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
		i = j
	}
	return out
}

// ---- element hiding ----

// CSS returns the style sheet that hides ads on a page of host; words are the class names and
// ids (any word) found in the page, so only generic rules that can apply are included.
func (pf *PageFilter) CSS(host string, words map[string]bool) string {
	site, generic := pf.CSSParts(host, words)
	return site + generic
}

// CSSParts gives the page's CSS in two parts: the site's own rules (used at once) and the
// rules for every site (switched on a moment later, as uBlock does: a page's instant "is an ad
// blocker on?" check then finds nothing hidden).
func (pf *PageFilter) CSSParts(host string, words map[string]bool) (string, string) {
	if pf == nil {
		return "", ""
	}
	host = strings.ToLower(host)
	var parents []string
	for d := host; ; {
		parents = append(parents, d)
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	for _, d := range parents {
		if pf.noCosmetic[d] {
			return "", ""
		}
	}
	except := map[string]bool{}
	noGeneric := false
	for _, d := range parents {
		for s := range pf.hideException[d] {
			except[s] = true
		}
		for _, s := range pf.hideSiteNot[d] {
			except[s] = true
		}
		if pf.noGeneric[d] {
			noGeneric = true
		}
	}
	// example.* rules (also www.example.*)
	wild := wildcardNames(host)
	var sels []string
	seen := map[string]bool{}
	add := func(s string) {
		if !except[s] && !pf.genericExcept[s] && !seen[s] {
			seen[s] = true
			sels = append(sels, s)
		}
	}
	for _, d := range append(parents, wild...) {
		for _, s := range pf.hideSite[d] {
			if !except[s] && !seen[s] {
				seen[s] = true
				sels = append(sels, s)
			}
		}
	}
	siteCount := len(sels)
	if !noGeneric {
		for _, s := range pf.hideAlways {
			add(s)
		}
		for w := range words {
			for _, s := range pf.hideByKey[w] {
				add(s)
			}
		}
	}
	var b, g strings.Builder
	for i, s := range sels {
		w := &b
		if i >= siteCount {
			w = &g
		}
		w.WriteString(s)
		w.WriteString("{display:none!important}\n")
	}
	for _, d := range append(parents, wild...) {
		for _, c := range pf.cssSite[d] {
			b.WriteString(c)
			b.WriteByte('\n')
		}
	}
	return b.String(), g.String()
}

// pageWords collects the words of a page (class names, ids and anything else that looks like
// one), to pick the generic hiding rules that can apply.
func pageWords(html []byte) map[string]bool {
	w := map[string]bool{}
	for i := 0; i < len(html); {
		if !isIdentChar(html[i]) {
			i++
			continue
		}
		j := i
		for j < len(html) && isIdentChar(html[j]) {
			j++
		}
		if j-i >= 2 && j-i <= 64 {
			w[string(html[i:j])] = true
		}
		i = j
	}
	return w
}

// uboStyle splits "selector:style(declarations)" (the :style() part last).
func uboStyle(body string) (sel, decl string, ok bool) {
	i := strings.LastIndex(body, ":style(")
	if i < 0 || !strings.HasSuffix(body, ")") {
		return "", "", false
	}
	return strings.TrimSpace(body[:i]), strings.TrimSpace(body[i+len(":style(") : len(body)-1]), true
}

// longestLiteral is the longest run of plain text in a pattern (between *, ^ and |).
func longestLiteral(p string) int {
	best := 0
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '*' || r == '^' || r == '|' }) {
		for _, scheme := range []string{"https://", "http://", "https:", "http:", "://", "http", "s://"} {
			part = strings.TrimPrefix(part, scheme)
		}
		if len(part) > best {
			best = len(part)
		}
	}
	return best
}

type popRule struct {
	re      string // JavaScript regular expression for the address
	domains []string
	not     []string
}

// addPopupJS keeps a pop-up rule for the page script. Rules that only name a server ("||ads.com^")
// are left out: those servers are already blocked by name.
func (pf *PageFilter) addPopupJS(pattern string, isRe bool, r *netRule) {
	var re string
	if isRe {
		re = pattern[1 : len(pattern)-1]
	} else {
		if d := strings.TrimSuffix(strings.TrimPrefix(pattern, "||"), "^"); strings.HasPrefix(pattern, "||") && validDomain(d) && len(r.domains) == 0 {
			return
		}
		re = abpToRegex(pattern)
	}
	pf.popJS = append(pf.popJS, popRule{re, r.domains, r.notDomains})
}

// abpToRegex turns an address pattern ("||ads.example^", "/pop.php?*&zone=") into a regular
// expression (JavaScript and Go read it the same way).
func abpToRegex(p string) string {
	var b strings.Builder
	if strings.HasPrefix(p, "||") {
		b.WriteString(`^[a-z][a-z0-9+.-]*://([^/?#]*\.)?`)
		p = p[2:]
	} else if strings.HasPrefix(p, "|") {
		b.WriteString("^")
		p = p[1:]
	}
	end := strings.HasSuffix(p, "|")
	p = strings.TrimSuffix(p, "|")
	for _, c := range p {
		switch c {
		case '*':
			b.WriteString(".*")
		case '^':
			b.WriteString(`([^\w.%-]|$)`)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if end {
		b.WriteString("$")
	}
	return b.String()
}

// PopupScript is the page-script call that stops pop-up ad tabs on this site ("" if none).
func (pf *PageFilter) PopupScript(host string) string {
	if pf == nil || len(pf.popJS) == 0 {
		return ""
	}
	names := map[string]bool{}
	for _, d := range append(hostParents(strings.ToLower(host)), wildcardNames(host)...) {
		names[d] = true
	}
	res := []string{"aspida-popups"}
	for _, r := range pf.popJS {
		ok := len(r.domains) == 0
		for _, d := range r.domains {
			if names[d] {
				ok = true
			}
		}
		for _, d := range r.not {
			if names[d] {
				ok = false
			}
		}
		if ok {
			res = append(res, r.re)
		}
	}
	if len(res) == 1 {
		return ""
	}
	b, _ := json.Marshal(res)
	return string(b)
}
