package engine

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// Page scripts ("scriptlets"): small scripts the lists ask to run in a page, written as
// "site#%#//scriptlet('name', 'arg', …)" (AdGuard) or "site##+js(name, arg, …)" (uBlock Origin).
// They click "Reject" on cookie notices, set consent cookies, stop video-ad and anti-adblock
// code. Aspida runs its own version of the common ones (scriptlets.js).

//go:embed scriptlets.js
var scriptletsJS string

// The scriptlets Aspida runs, under every name lists use for them.
var scriptletNames = map[string]string{}

func init() {
	for canon, names := range map[string][]string{
		"set-constant":                     {"set", "set-constant"},
		"trusted-set-constant":             {"trusted-set-constant", "trusted-set"},
		"abort-on-property-read":           {"aopr", "abort-on-property-read"},
		"abort-on-property-write":          {"aopw", "abort-on-property-write"},
		"abort-current-inline-script":      {"acis", "abort-current-inline-script"},
		"abort-current-script":             {"acs", "abort-current-script"},
		"abort-on-stack-trace":             {"aost", "abort-on-stack-trace"},
		"prevent-setTimeout":               {"nostif", "no-setTimeout-if", "setTimeout-defuser", "prevent-setTimeout"},
		"prevent-setInterval":              {"nosiif", "no-setInterval-if", "setInterval-defuser", "prevent-setInterval"},
		"adjust-setTimeout":                {"nano-stb", "nano-setTimeout-booster", "adjust-setTimeout"},
		"adjust-setInterval":               {"nano-sib", "nano-setInterval-booster", "adjust-setInterval"},
		"prevent-addEventListener":         {"aeld", "addEventListener-defuser", "prevent-addEventListener"},
		"prevent-window-open":              {"nowoif", "no-window-open-if", "window.open-defuser", "prevent-window-open"},
		"prevent-fetch":                    {"no-fetch-if", "prevent-fetch"},
		"prevent-xhr":                      {"no-xhr-if", "prevent-xhr"},
		"json-prune":                       {"json-prune"},
		"json-prune-fetch-response":        {"json-prune-fetch-response"},
		"json-prune-xhr-response":          {"json-prune-xhr-response"},
		"remove-class":                     {"rc", "remove-class"},
		"aspida-hide":                      {"aspida-hide"},
		"hide-in-shadow-dom":               {"hide-in-shadow-dom"},
		"noeval":                           {"noeval", "noeval.js", "silent-noeval", "noeval-silent"},
		"nowebrtc":                         {"nowebrtc", "nowebrtc.js", "nowrtc"},
		"nobab":                            {"nobab", "nobab.js", "bab-defuser", "prevent-bab", "nobab2", "nofab", "nofab.js", "fuckadblock.js-3.2.0"},
		"popads-dummy":                     {"popads-dummy", "popads-dummy.js", "popads.net", "popads.net.js"},
		"remove-attr":                      {"ra", "remove-attr"},
		"set-attr":                         {"set-attr"},
		"remove-cookie":                    {"cookie-remover", "remove-cookie"},
		"set-cookie":                       {"set-cookie"},
		"trusted-set-cookie":               {"trusted-set-cookie"},
		"set-cookie-reload":                {"set-cookie-reload"},
		"trusted-set-cookie-reload":        {"trusted-set-cookie-reload"},
		"set-local-storage-item":           {"set-local-storage-item"},
		"trusted-set-local-storage-item":   {"trusted-set-local-storage-item"},
		"set-session-storage-item":         {"set-session-storage-item"},
		"trusted-set-session-storage-item": {"trusted-set-session-storage-item"},
		"trusted-click-element":            {"trusted-click-element"},
		"remove-node-text":                 {"rmnt", "remove-node-text"},
		"trusted-replace-node-text":        {"trusted-replace-node-text", "rpnt", "replace-node-text", "trusted-rpnt"},
		"prevent-eval-if":                  {"noeval-if", "prevent-eval-if"},
		"prevent-element-src-loading":      {"prevent-element-src-loading"},
		"trusted-replace-argument":         {"trusted-replace-argument"},
		"trusted-suppress-native-method":   {"trusted-suppress-native-method"},
		"trusted-prevent-dom-bypass":       {"trusted-prevent-dom-bypass"},
		"href-sanitizer":                   {"href-sanitizer", "urlskip"},
		"trusted-create-html":              {"trusted-create-html"},
		"trusted-override-element-method":  {"trusted-override-element-method"},
		"trusted-replace-outbound-text":    {"trusted-replace-outbound-text"},
		"trusted-replace-fetch-response":   {"trusted-replace-fetch-response", "trusted-rpfr"},
		"trusted-replace-xhr-response":     {"trusted-replace-xhr-response"},
		"json-edit":                        {"json-edit"},
		"trusted-json-edit":                {"trusted-json-edit"},
		"json-edit-fetch-response":         {"json-edit-fetch-response"},
		"trusted-json-edit-fetch-response": {"trusted-json-edit-fetch-response"},
		"json-edit-xhr-response":           {"json-edit-xhr-response"},
		"trusted-json-edit-xhr-response":   {"trusted-json-edit-xhr-response"},
		"jsonl-edit-xhr-response":          {"jsonl-edit-xhr-response"},
		"trusted-jsonl-edit-xhr-response":  {"trusted-jsonl-edit-xhr-response"},
		"xml-prune":                        {"xml-prune"},
		"m3u-prune":                        {"m3u-prune"},
		"trusted-prevent-fetch":            {"trusted-prevent-fetch"},
		"trusted-prevent-xhr":              {"trusted-prevent-xhr"},
		"trusted-set-attr":                 {"trusted-set-attr"},
		"refresh-defuser":                  {"refresh-defuser", "prevent-refresh"},
		"no-requestAnimationFrame-if":      {"norafif", "no-requestAnimationFrame-if", "prevent-requestAnimationFrame"},
		"prevent-innerHTML":                {"prevent-innerHTML"},
		"spoof-css":                        {"spoof-css"},
		"disable-newtab-links":             {"disable-newtab-links"},
		"alert-buster":                     {"alert-buster"},
		"prevent-dialog":                   {"prevent-dialog"},
		"window-close-if":                  {"window-close-if"},
		"prevent-canvas":                   {"prevent-canvas"},
		"prevent-navigation":               {"prevent-navigation"},
		"fingerprint2":                     {"fingerprint2"},
		"trusted-edit-inbound-object":      {"trusted-edit-inbound-object"},
		"edit-object-on-setter":            {"edit-object-on-setter"},
		"trusted-edit-object-on-setter":    {"trusted-edit-object-on-setter"},
		"prevent-clipboard-write":          {"prevent-clipboard-write"},
		"json-edit-fetch-request":          {"json-edit-fetch-request"},
		"trusted-json-edit-fetch-request":  {"trusted-json-edit-fetch-request"},
		"mpegdash-prune":                   {"mpegdash-prune"},
		"multiup":                          {"multiup"},
		"google-ima":                       {"google-ima", "google-ima3"},
		"proxy-apply-config":               {"proxy-apply-config"},
	} {
		for _, n := range names {
			scriptletNames[n] = canon
		}
	}
}

// parseAdGuardScriptlet reads "//scriptlet('name', 'a', "b")".
func parseAdGuardScriptlet(body string) []string {
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, "//scriptlet(") || !strings.HasSuffix(body, ")") {
		return nil
	}
	in := body[len("//scriptlet(") : len(body)-1]
	var out []string
	for i := 0; i < len(in); {
		c := in[i]
		if c == ' ' || c == ',' || c == '\t' {
			i++
			continue
		}
		if c != '\'' && c != '"' {
			return nil
		}
		var b strings.Builder
		j := i + 1
		for ; j < len(in) && in[j] != c; j++ {
			if in[j] == '\\' && j+1 < len(in) {
				j++
				if in[j] != '\'' && in[j] != '"' && in[j] != '\\' {
					b.WriteByte('\\')
				}
			}
			b.WriteByte(in[j])
		}
		if j >= len(in) {
			return nil
		}
		out = append(out, b.String())
		i = j + 1
	}
	return out
}

// parseUBOScriptlet reads "+js(name, a, b)".
func parseUBOScriptlet(body string) []string {
	if !strings.HasPrefix(body, "+js(") || !strings.HasSuffix(body, ")") {
		return nil
	}
	in := body[4 : len(body)-1]
	var out []string
	var b strings.Builder
	for i := 0; i < len(in); i++ {
		if in[i] == '\\' && i+1 < len(in) && in[i+1] == ',' {
			b.WriteByte(',')
			i++
			continue
		}
		if in[i] == ',' {
			out = append(out, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(in[i])
	}
	out = append(out, b.String())
	for i := range out {
		s := strings.TrimSpace(out[i])
		if len(s) >= 2 && (s[0] == '\'' || s[0] == '"' || s[0] == '`') && s[len(s)-1] == s[0] {
			s = s[1 : len(s)-1]
		}
		out[i] = s
	}
	return out
}

// scriptletCall turns a parsed rule into the call Aspida runs ("" if it isn't one Aspida has).
func scriptletCall(args []string, ubo bool) string {
	if len(args) == 0 {
		return ""
	}
	name := strings.TrimSuffix(strings.TrimPrefix(args[0], "ubo-"), ".js")
	canon, ok := scriptletNames[name]
	if !ok {
		return ""
	}
	rest := args[1:]
	if canon == "trusted-replace-node-text" && (ubo || name == "rpnt" || name == "replace-node-text" || name == "trusted-rpnt") {
		// uBO: (node, pattern, replacement, …); AdGuard: (node, textMatch, pattern, replacement).
		if len(rest) < 2 {
			return ""
		}
		if len(rest) == 2 {
			rest = append(rest, "") // no replacement: the text goes
		}
		rest = []string{rest[0], rest[1], rest[1], rest[2]}
	}
	b, _ := json.Marshal(append([]string{canon}, rest...))
	return string(b)
}

// addScriptlet stores a "#%#" / "#@%#" / "##+js" / "#@#+js" rule.
func (pf *PageFilter) addScriptlet(domains, body string, exception, ubo bool) {
	var args []string
	if ubo {
		args = parseUBOScriptlet(body)
	} else {
		args = parseAdGuardScriptlet(body)
	}
	if exception && (len(args) == 0 || (len(args) == 1 && args[0] == "")) && (body == "//scriptlet()" || body == "+js()") {
		// "site#@%#//scriptlet()": no page scripts on that site.
		for _, d := range splitDomains(domains) {
			pf.noScripts[d] = true
		}
		return
	}
	call := scriptletCall(args, ubo)
	if call == "" {
		if len(args) == 0 {
			pf.skip("script: plain JavaScript")
		} else {
			pf.skip("script: " + args[0] + " (not supported)")
		}
		return
	}
	pf.addCall(domains, call, exception)
}

// addCall stores one page-script call for some sites (or every site), or an exception for it.
func (pf *PageFilter) addCall(domains, call string, exception bool) {
	if exception {
		for _, d := range splitDomains(domains) {
			if pf.scriptExcept[d] == nil {
				pf.scriptExcept[d] = map[string]bool{}
			}
			pf.scriptExcept[d][call] = true
		}
		return
	}
	pf.Scriptlets++
	ds := splitDomains(domains)
	if len(ds) == 0 {
		pf.scriptAlways = append(pf.scriptAlways, call)
		return
	}
	var not []string
	for _, d := range ds {
		if strings.HasPrefix(d, "~") {
			not = append(not, d[1:])
		}
	}
	for _, d := range ds {
		if strings.HasPrefix(d, "~") {
			continue
		}
		pf.scriptSite[d] = append(pf.scriptSite[d], call)
		for _, n := range not {
			if pf.scriptExcept[n] == nil {
				pf.scriptExcept[n] = map[string]bool{}
			}
			pf.scriptExcept[n][call] = true
		}
	}
	if len(not) > 0 && len(ds) == len(not) {
		// "~site#%#…": everywhere except those sites.
		pf.scriptAlways = append(pf.scriptAlways, call)
	}
}

// Scripts gives the page scripts for a site, as a JSON array of calls ("" for none).
func (pf *PageFilter) Scripts(host string) string {
	if pf == nil {
		return ""
	}
	host = strings.ToLower(host)
	parents := hostParents(host)
	except := map[string]bool{}
	for _, d := range parents {
		if pf.noScripts[d] || pf.noCosmetic[d] {
			return ""
		}
		for c := range pf.scriptExcept[d] {
			except[c] = true
		}
	}
	var calls []string
	seen := map[string]bool{}
	add := func(c string) {
		if !except[c] && !seen[c] {
			seen[c] = true
			calls = append(calls, c)
		}
	}
	for _, d := range append(parents, wildcardNames(host)...) {
		for _, c := range pf.scriptSite[d] {
			add(c)
		}
	}
	for _, c := range pf.scriptAlways {
		add(c)
	}
	if len(calls) == 0 {
		return ""
	}
	return "[" + strings.Join(calls, ",") + "]"
}

// pageScript is the inline script for a page and its CSP hash.
func pageScript(calls string) (string, string) {
	js := scriptletsJS + "(" + calls + ");"
	if strings.Contains(calls, `["google-ima"]`) {
		// The video-ad system stand-in, in the page itself (for players that load it their own way).
		if si, ok := standInFile("google-ima.js", tScript); ok {
			js = string(si.body) + "\n" + js
		}
	}
	sum := sha256.Sum256([]byte(js))
	return js, "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func hostParents(host string) []string {
	var parents []string
	for d := host; ; {
		parents = append(parents, d)
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return parents
}

// wildcardNames gives "example.*" and "www.example.*" for www.example.co.uk (rules for every
// country domain of a site).
func wildcardNames(host string) []string {
	suffix := publicSuffix(host)
	if suffix == "" || suffix == host {
		return nil
	}
	var out []string
	for _, d := range hostParents(host) {
		if len(d) > len(suffix) && strings.HasSuffix(d, "."+suffix) {
			out = append(out, strings.TrimSuffix(d, "."+suffix)+".*")
		}
	}
	return out
}

// addProcedural stores an advanced hiding rule (#?#, #$?#, or ## with :has-text() and the like),
// done in the page by the page script. Rules for every site are skipped (too costly everywhere).
func (pf *PageFilter) addProcedural(domains, sel, action, css string, exception bool) {
	if domains == "" || strings.HasPrefix(domains, "~") && !strings.Contains(domains, ",") && false {
		pf.skip("hide: advanced, for every site")
		return
	}
	only := true
	for _, d := range splitDomains(domains) {
		if !strings.HasPrefix(d, "~") {
			only = false
		}
	}
	if only {
		pf.skip("hide: advanced, for every site")
		return
	}
	// Actions written at the end: take attributes or classes away, or hide everything else.
	for _, a := range []string{"remove-attr", "remove-class"} {
		if strings.HasSuffix(sel, ")") {
			if i := strings.LastIndex(sel, ":"+a+"("); i > 0 && action == "hide" {
				action, css, sel = a, strings.Trim(sel[i+len(a)+2:len(sel)-1], `"' `), sel[:i]
			}
		}
	}
	if strings.HasSuffix(sel, ":others()") && action == "hide" {
		action, sel = "others", strings.TrimSuffix(sel, ":others()")
	}
	// :watch-attr() only says "check again when attributes change": the page script watches anyway.
	if i := strings.Index(sel, ":watch-attr("); i >= 0 {
		if j := strings.Index(sel[i:], ")"); j > 0 {
			sel = sel[:i] + sel[i+j+1:]
		}
	}
	for _, m := range []string{":matches-prop(", ":-ext-", "+js("} {
		if strings.Contains(sel, m) {
			pf.skip("hide: advanced, " + strings.Trim(m, ":(") + " (not supported)")
			return
		}
	}
	b, _ := json.Marshal([]string{"aspida-hide", sel, action, css})
	if !exception {
		pf.Hides++
	}
	pf.addCall(domains, string(b), exception)
}

// bracesOutside tells whether s has { or } outside quotes (inside quotes they are just text).
func bracesOutside(s string) bool {
	q := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == '\\' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '{' || c == '}':
			return true
		}
	}
	return false
}
