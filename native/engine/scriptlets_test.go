package engine

import (
	"strings"
	"testing"
)

func TestScriptletParse(t *testing.T) {
	a := parseAdGuardScriptlet(`//scriptlet('trusted-click-element', 'button[id="L2AGLb"] > div', '', '1000')`)
	if len(a) != 4 || a[1] != `button[id="L2AGLb"] > div` || a[3] != "1000" {
		t.Fatalf("adguard: %q", a)
	}
	if a := parseAdGuardScriptlet(`//scriptlet("set-constant", "a.b", "it\'s")`); len(a) != 3 || a[2] != `it's` {
		t.Fatalf("escapes: %q", a)
	}
	u := parseUBOScriptlet(`+js(set-cookie, consent, true, /)`)
	if len(u) != 4 || u[0] != "set-cookie" || u[2] != "true" {
		t.Fatalf("ubo: %q", u)
	}
	if u := parseUBOScriptlet(`+js(aeld, click, /a\,b/)`); len(u) != 3 || u[2] != "/a,b/" {
		t.Fatalf("ubo comma: %q", u)
	}
	if c := scriptletCall([]string{"ubo-aopr.js", "adsbygoogle"}, false); c != `["abort-on-property-read","adsbygoogle"]` {
		t.Fatalf("alias: %s", c)
	}
	if c := scriptletCall([]string{"rpnt", "script", "ads", "x"}, true); c != `["trusted-replace-node-text","script","ads","ads","x"]` {
		t.Fatalf("rpnt: %s", c)
	}
	if scriptletCall([]string{"no-such-thing"}, false) != "" {
		t.Fatal("unknown scriptlet accepted")
	}
}

func TestScriptletsForSites(t *testing.T) {
	pf := NewPageFilter()
	for _, l := range []string{
		`www.google.*#%#//scriptlet('trusted-click-element', 'button#L2AGLb')`,
		`news.test,~sport.news.test##+js(set-cookie, consent, true)`,
		`#%#//scriptlet('abort-on-property-read', 'adblockDetector')`,
		`quiet.test#@%#//scriptlet()`,
		`fine.test#@%#//scriptlet('abort-on-property-read', 'adblockDetector')`,
		`raw.test#%#window.x = 1;`,
		`@@||nojs.test^$jsinject`,
	} {
		pf.AddLine(l)
	}
	if s := pf.Scripts("www.google.gr"); !strings.Contains(s, "L2AGLb") || !strings.Contains(s, "adblockDetector") {
		t.Fatalf("google: %s", s)
	}
	if s := pf.Scripts("news.test"); !strings.Contains(s, `["set-cookie","consent","true"]`) {
		t.Fatalf("news: %s", s)
	}
	if s := pf.Scripts("sport.news.test"); strings.Contains(s, "consent") {
		t.Fatalf("~domain ignored: %s", s)
	}
	if s := pf.Scripts("quiet.test"); s != "" {
		t.Fatalf("scriptlet() exception: %s", s)
	}
	if s := pf.Scripts("fine.test"); strings.Contains(s, "adblockDetector") {
		t.Fatalf("exception: %s", s)
	}
	if s := pf.Scripts("nojs.test"); s != "" {
		t.Fatalf("$jsinject: %s", s)
	}
	if s := pf.Scripts("raw.test"); strings.Contains(s, "window.x") {
		t.Fatal("plain JavaScript must not run")
	}
	js, hash := pageScript(pf.Scripts("news.test"))
	if !strings.HasPrefix(hash, "sha256-") || !strings.HasSuffix(js, ");") {
		t.Fatal("page script")
	}
}

func TestScriptCSP(t *testing.T) {
	cases := map[string]string{
		"default-src 'self'":                                 "default-src 'self'; script-src-elem 'self' 'sha256-X'",
		"script-src 'self' 'nonce-abc' 'strict-dynamic'":     "script-src 'self' 'nonce-abc' 'strict-dynamic' 'sha256-X'",
		"script-src 'self' 'unsafe-inline'":                  "script-src 'self' 'unsafe-inline'",
		"img-src *":                                          "img-src *",
		"script-src-elem 'self'; script-src 'unsafe-inline'": "script-src-elem 'self' 'sha256-X'; script-src 'unsafe-inline'",
	}
	for in, want := range cases {
		if got := addSource(in, "script", " 'sha256-X'"); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}
