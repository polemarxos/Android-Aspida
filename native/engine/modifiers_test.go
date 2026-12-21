package engine

import (
	"net/http"
	"strings"
	"testing"
)

func modFilter(lines ...string) *PageFilter {
	pf := NewPageFilter()
	for _, l := range lines {
		pf.AddLine(l)
	}
	return pf
}

func req(u string, typ int, page string) *Request {
	h := u[strings.Index(u, "://")+3:]
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	return &Request{URL: u, Host: h, Type: typ, PageHost: page, ThirdParty: !sameSite(h, page), Method: "GET"}
}

func TestRemoveParam(t *testing.T) {
	pf := modFilter("$removeparam=utm_source", "$removeparam=/^fbclid=/", "||shop.example^$removeparam", "@@||keep.example^$removeparam=utm_source")
	u := "https://news.example/a?id=5&utm_source=x&fbclid=abc&b=2"
	if got := RemoveParams(u, pf.Mods(req(u, tDocument, "news.example"), "removeparam")); got != "https://news.example/a?id=5&b=2" {
		t.Fatal(got)
	}
	u = "https://shop.example/p?a=1&b=2"
	if got := RemoveParams(u, pf.Mods(req(u, tDocument, "shop.example"), "removeparam")); got != "https://shop.example/p" {
		t.Fatal(got)
	}
	u = "https://keep.example/?utm_source=x"
	if got := RemoveParams(u, pf.Mods(req(u, tDocument, "keep.example"), "removeparam")); got != u {
		t.Fatal("exception: " + got)
	}
}

func TestURLSkip(t *testing.T) {
	pf := modFilter("||l.facebook.com/l.php?u=$doc,urlskip=?u", "||go.example/x/$doc,urlskip=/\\/x\\/([A-Za-z0-9=]+)/ -base64")
	u := "https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.example.org%2Fpage&h=AT0"
	rs := pf.Mods(req(u, tDocument, "l.facebook.com"), "urlskip")
	if len(rs) != 1 || URLSkip(u, rs[0].mod.value) != "https://www.example.org/page" {
		t.Fatalf("%d %v", len(rs), rs)
	}
	u = "https://go.example/x/aHR0cHM6Ly9leGFtcGxlLmNvbS9h"
	rs = pf.Mods(req(u, tDocument, "go.example"), "urlskip")
	if len(rs) != 1 || URLSkip(u, rs[0].mod.value) != "https://example.com/a" {
		t.Fatal("base64")
	}
	if URLSkip("https://x.example/?u=javascript:alert(1)", "?u") != "" {
		t.Fatal("non-web address accepted")
	}
}

func TestCSPAndPermissions(t *testing.T) {
	pf := modFilter("||site.example^$csp=worker-src 'none'", "@@||site.example/ok^$csp", "||site.example^$permissions=browsing-topics=()|camera=()")
	if rs := pf.Mods(req("https://site.example/", tDocument, "site.example"), "csp"); len(rs) != 1 || rs[0].mod.value != "worker-src 'none'" {
		t.Fatal("csp")
	}
	if rs := pf.Mods(req("https://site.example/ok/", tDocument, "site.example"), "csp"); len(rs) != 0 {
		t.Fatal("csp exception")
	}
	if rs := pf.Mods(req("https://site.example/", tDocument, "site.example"), "permissions"); len(rs) != 1 {
		t.Fatal("permissions")
	}
}

func TestReplaceAndHeader(t *testing.T) {
	pf := modFilter(`||video.example/api/watch?$xhr,1p,replace=/"adPlacements"/"no_ads"/g`, "||cdn.example^$header=x-ad-server:/^yes/", "||cdn2.example^$header=via")
	q := req("https://video.example/api/watch?v=1", tXHR, "video.example")
	if got := ReplaceText(`{"adPlacements":[1],"x":"adPlacements","adPlacements":2}`, pf.Mods(q, "replace")); got != `{"no_ads":[1],"x":"no_ads","no_ads":2}` {
		t.Fatal(got)
	}
	if !HeaderBlocks(http.Header{"X-Ad-Server": {"yes-1"}}, pf.Mods(req("https://cdn.example/a.js", tScript, "site.example"), "header")) {
		t.Fatal("header value")
	}
	if HeaderBlocks(http.Header{"X-Ad-Server": {"no"}}, pf.Mods(req("https://cdn.example/a.js", tScript, "site.example"), "header")) {
		t.Fatal("header other value")
	}
	if !HeaderBlocks(http.Header{"Via": {"1.1 x"}}, pf.Mods(req("https://cdn2.example/a.js", tScript, "site.example"), "header")) {
		t.Fatal("header any value")
	}
}

func TestUritransform(t *testing.T) {
	pf := modFilter(`||img.example/impf/$image,uritransform=/^\/impf\/+//`)
	u := "https://img.example/impf/photo.jpg?s=1"
	if got := TransformURL(u, pf.Mods(req(u, tImage, "site.example"), "uritransform")); got != "https://img.example/photo.jpg?s=1" {
		t.Fatal(got)
	}
}

func TestToMethodStrictLookahead(t *testing.T) {
	pf := modFilter(".com/c/*?s1=$doc,to=com", "||api.example^$xhr,method=post", "||cdn.example^$script,strict3p", `/^https:\/\/[a-z]{8}\.top\/(?!api)[a-z]{4,}\.json$/$xhr,3p`)
	if !pf.Blocked(req("https://bad.com/c/x?s1=2", tDocument, "bad.com")) || pf.Blocked(req("https://bad.net/c/x?s1=2", tDocument, "bad.net")) {
		t.Fatal("to=")
	}
	p := req("https://api.example/v1", tXHR, "site.example")
	if pf.Blocked(p) {
		t.Fatal("method=post blocked a GET")
	}
	p.Method = "POST"
	if !pf.Blocked(p) {
		t.Fatal("method=post")
	}
	if pf.Blocked(req("https://cdn.example/a.js", tScript, "cdn.example")) || !pf.Blocked(req("https://cdn.example/a.js", tScript, "www.cdn.example")) {
		t.Fatal("strict3p")
	}
	if !pf.Blocked(req("https://abcdefgh.top/data.json", tXHR, "site.example")) || pf.Blocked(req("https://abcdefgh.top/apix.json", tXHR, "site.example")) {
		t.Fatal("look-ahead regex")
	}
}

func TestOptionsParsing(t *testing.T) {
	pf := NewPageFilter()
	pf.Skipped = map[string]int{}
	pf.AddLine(`/^https:\/\/[a-z]{8}\.com\/js\/[a-z]{4,5}\.js$/$script,3p,match-case`)
	pf.AddLine(`||ex.com/a$xhr,replace=/x{1\,3}/y/`)
	pf.AddLine(`*$doc,ipaddress=/^10\.9\.9\.\d+$/`)
	pf.AddLine(`||ads.ex.com^$script,redirect-rule=noopjs`)
	pf.AddLine(`*$ping,third-party`)
	for why, n := range pf.Skipped {
		t.Errorf("skipped %d: %s", n, why)
	}
	if a, b := splitOptions(`script,to=a.com|~b.com,replace=/a{2,3}/b/,3p`), 4; len(a) != b {
		t.Errorf("splitOptions = %q", a)
	}
	if v := pf.Blocked(&Request{URL: "https://abcdefgh.com/js/abcd.js", Host: "abcdefgh.com", Type: tScript, ThirdParty: true, PageHost: "news.org"}); !v {
		t.Error("regex rule with $ in the pattern should block")
	}
	if pf.Blocked(&Request{URL: "https://ads.ex.com/x.js", Host: "ads.ex.com", Type: tScript, ThirdParty: true, PageHost: "news.org"}) {
		t.Error("redirect-rule alone blocked")
	}
}

func TestStandIns(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`||imasdk.googleapis.com/js/sdkloader/ima3.js$script,redirect=google-ima.js,domain=news.example`)
	pf.AddLine(`||ads.example/gpt.js$script,domain=blog.example`)
	pf.AddLine(`||ads.example/gpt.js$script,redirect-rule=googletagservices_gpt.js:5`)
	pf.AddLine(`||ads.example/gpt.js$script,redirect-rule=noopjs`)
	pf.AddLine(`@@||ads.example/gpt.js$script,redirect-rule,domain=quiet.example`)
	pf.AddLine(`||ads.example/pixel.png$image,redirect=2x2.png`)
	q := func(u, page string, typ int) *Request {
		h, _ := urlHost(u)
		return &Request{URL: u, Host: h, Type: typ, ThirdParty: true, PageHost: page}
	}
	// $redirect: blocked, with the stand-in.
	r := q("https://imasdk.googleapis.com/js/sdkloader/ima3.js", "news.example", tScript)
	if !pf.Blocked(r) {
		t.Fatal("ima3.js not blocked")
	}
	if si, ok := pf.StandIn(r); !ok || !strings.Contains(string(si.body), "google.ima") || si.ctype != "application/javascript" {
		t.Errorf("ima stand-in = %q %v", si.ctype, ok)
	}
	// Elsewhere the rule doesn't apply.
	if pf.Blocked(q("https://imasdk.googleapis.com/js/sdkloader/ima3.js", "other.example", tScript)) {
		t.Error("ima3.js blocked on another site")
	}
	// redirect-rule: only when another rule blocks; the higher priority wins.
	r = q("https://ads.example/gpt.js", "blog.example", tScript)
	if !pf.Blocked(r) {
		t.Fatal("gpt.js not blocked")
	}
	if si, ok := pf.StandIn(r); !ok || !strings.Contains(string(si.body), "googletag") {
		t.Errorf("gpt stand-in missing or wrong (%v)", ok)
	}
	if pf.Blocked(q("https://ads.example/gpt.js", "free.example", tScript)) {
		t.Error("redirect-rule blocked on its own")
	}
	// "@@…$redirect-rule" turns the stand-in off but keeps the block.
	pf.AddLine(`||ads.example/gpt.js$script,domain=quiet.example`)
	r = q("https://ads.example/gpt.js", "quiet.example", tScript)
	if !pf.Blocked(r) {
		t.Error("@@$redirect-rule unblocked the request")
	}
	if _, ok := pf.StandIn(r); ok {
		t.Error("stand-in given although an exception turned it off")
	}
	if si, ok := pf.StandIn(q("https://ads.example/pixel.png", "x.example", tImage)); !ok || si.ctype != "image/png" {
		t.Error("png stand-in missing")
	}
	// Servers with stand-ins or exceptions are known.
	if !pf.HandlesServer("imasdk.googleapis.com") || !pf.HandlesServer("ads.example") || pf.HandlesServer("googleapis.com") {
		t.Error("HandlesServer wrong")
	}
	// A server blocked by name: everything on it is blocked, unless an exception allows it.
	pf.AddLine(`@@||imasdk.googleapis.com/js/sdkloader/ima3.js$domain=player.example`)
	r = q("https://imasdk.googleapis.com/js/sdkloader/ima3.js", "player.example", tScript)
	r.ServerBlocked = true
	if pf.Blocked(r) {
		t.Error("exception for a server blocked by name ignored")
	}
	r = q("https://imasdk.googleapis.com/x/other.js", "player.example", tScript)
	r.ServerBlocked = true
	if !pf.Blocked(r) {
		t.Error("server blocked by name let through")
	}
	// Every stand-in name in the alias table has a file.
	for name, file := range standInAlias {
		if _, ok := standInFile(file, tScript); !ok {
			t.Errorf("stand-in %s → %s has no file", name, file)
		}
	}
}

func TestRequestHeaderRule(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`||workers.dev/index.js$script,3p,requestheader=Cookie:*doubleclick.net*`)
	r := &Request{URL: "https://x.workers.dev/index.js", Host: "x.workers.dev", Type: tScript, ThirdParty: true, PageHost: "site.example"}
	r.Header = func(string) string { return "a=1; ref=doubleclick.net/x" }
	if !pf.Blocked(r) {
		t.Error("requestheader rule didn't block")
	}
	r.Header = func(string) string { return "a=1" }
	if pf.Blocked(r) {
		t.Error("requestheader rule blocked without the header")
	}
}

func TestGoogleIMAScriptlet(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`video.example,player.example##+js(google-ima)`)
	pf.AddLine(`player.example#@#+js(google-ima)`)
	js, _ := pageScript(pf.Scripts("video.example"))
	if !strings.Contains(js, "google.ima = ima") {
		t.Error("google-ima stand-in not in the page script")
	}
	if c := pf.Scripts("player.example"); strings.Contains(c, "google-ima") {
		t.Errorf("exception ignored: %s", c)
	}
	js, _ = pageScript(`[["set-constant","a","1"]]`)
	if strings.Contains(js, "google.ima = ima") {
		t.Error("google-ima stand-in added to every page")
	}
}

func TestPatternRuleSites(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`/consent.[\s\S]*.de/$domain=mopo.de|yourjob.de`)
	pf.AddLine(`/track[0-9]+\.js/$script,domain=~quiet.example`)
	u := "https://consent.videosite.example/unified/code.js"
	if pf.Blocked(&Request{URL: u, Host: "consent.videosite.example", Type: tScript, PageHost: "www.videosite.example"}) {
		t.Error("a pattern rule for some sites blocked on another site")
	}
	if !pf.Blocked(&Request{URL: "https://consent.cmp.de/x.js", Host: "consent.cmp.de", Type: tScript, ThirdParty: true, PageHost: "www.mopo.de"}) {
		t.Error("pattern rule didn't block on its own site")
	}
	if pf.Blocked(&Request{URL: "https://cdn.example/track12.js", Host: "cdn.example", Type: tScript, ThirdParty: true, PageHost: "quiet.example"}) {
		t.Error("~domain ignored for a pattern rule")
	}
	if !pf.Blocked(&Request{URL: "https://cdn.example/track12.js", Host: "cdn.example", Type: tScript, ThirdParty: true, PageHost: "news.example"}) {
		t.Error("pattern rule didn't block elsewhere")
	}
}

func TestFrameBlocked(t *testing.T) {
	resetState(10350) // blocklist with ads.example.com, ad blocking on
	pf := NewPageFilter()
	pf.AddLine(`||cdn.example/adframe/$subdocument`)
	if !frameBlocked(pf, "https://ads.example.com/x.html", "news.example") {
		t.Error("frame on a server blocked by name not hidden")
	}
	if !frameBlocked(pf, "https://cdn.example/adframe/1.html", "news.example") {
		t.Error("frame blocked by a page rule not hidden")
	}
	if frameBlocked(pf, "https://cdn.example/video/1.html", "news.example") || frameBlocked(pf, "about:blank", "news.example") {
		t.Error("normal frame hidden")
	}
}
