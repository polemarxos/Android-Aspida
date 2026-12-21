package engine

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func testPF(rules string) *PageFilter {
	pf := NewPageFilter()
	pf.AddReader(strings.NewReader(rules))
	return pf
}

func TestPageFilterNetwork(t *testing.T) {
	pf := testPF(`
||ads.example.com^$script,image
/banner/ads/*
||cdn.site.com/ads/$script,third-party
||tracker.net^$domain=news.com|~blog.news.com
-ad-300x250.
|https://exact.com/x.js|
@@||ads.example.com/allowed.js
||vid.com/preroll$media,important
@@||vid.com^$media
||popup.com^$popup
|http*://*?$popup,third-party,domain=tube.com
example.org/track$removeparam=x
||whole.com^$document
@@||safe.com^$document
||cdn.site.com/ads/$image
`)
	cases := []struct {
		url, page string
		typ       int
		third     bool
		want      bool
	}{
		{"https://ads.example.com/x.js", "news.com", tScript, true, true},
		{"https://cdn.tubecdn.com/site.css?v=1", "tube.com", tStyle, true, false}, // a pop-up rule blocks no files
		{"https://sub.ads.example.com/a.png", "news.com", tImage, true, true},
		{"https://notads.example.com/x.js", "news.com", tScript, true, false},
		{"https://ads.example.com/allowed.js", "news.com", tScript, true, false},
		{"https://a.com/banner/ads/1.gif", "a.com", tImage, false, true},
		{"https://cdn.site.com/ads/a.js", "x.com", tScript, true, true},
		{"https://cdn.site.com/ads/a.js", "site.com", tScript, false, false}, // first party
		{"https://cdn.site.com/ads/a.png", "site.com", tImage, false, true},  // $image rule
		{"https://tracker.net/p", "www.news.com", tXHR, true, true},
		{"https://tracker.net/p", "blog.news.com", tXHR, true, false},
		{"https://tracker.net/p", "other.com", tXHR, true, false},
		{"https://img.com/x-ad-300x250.jpg", "img.com", tImage, false, true},
		{"https://exact.com/x.js", "a.com", tScript, true, true},
		{"https://exact.com/x.js?v=1", "a.com", tScript, true, false},
		{"https://vid.com/preroll.mp4", "a.com", tMedia, true, true}, // important beats exception
		{"https://popup.com/", "a.com", tDocument, false, false},
		{"https://example.org/track", "a.com", tXHR, true, false},                // removeparam: skipped
		{"https://ads.example.com/", "ads.example.com", tDocument, false, false}, // pages not blocked by plain rules
		{"https://whole.com/", "whole.com", tDocument, false, true},
		{"https://ads.example.com/x.js", "safe.com", tScript, true, false}, // $document exception
	}
	for _, c := range cases {
		q := &Request{URL: c.url, Host: hostOf(c.url), Type: c.typ, ThirdParty: c.third, PageHost: c.page}
		if got := pf.Blocked(q); got != c.want {
			t.Errorf("%s on %s: got %v", c.url, c.page, got)
		}
	}
}

func hostOf(u string) string {
	u = u[strings.Index(u, "://")+3:]
	if i := strings.IndexAny(u, "/?"); i >= 0 {
		u = u[:i]
	}
	return u
}

func TestPageFilterCosmetic(t *testing.T) {
	pf := testPF(`
##.ad-box
##div[id^="google_ads"]
###banner
news.com##.sponsor
~shop.com##.promo
news.com#@#.ad-box
example.*##.cookie-wall
site.com#$#body { overflow: auto !important; }
##.x:has-text(Ad)
example.com#%#//scriptlet("abort-on-property-read", "ads")
@@||plain.com^$generichide
@@||off.com^$elemhide
`)
	words := map[string]bool{"ad-box": true, "banner": true, "promo": true}
	css := pf.CSS("www.other.com", words)
	for _, want := range []string{".ad-box{", "#banner{", `div[id^="google_ads"]{`, ".promo{"} {
		if !strings.Contains(css, want) {
			t.Errorf("other.com lacks %s:\n%s", want, css)
		}
	}
	if strings.Contains(css, ".sponsor") || strings.Contains(css, "has-text") || strings.Contains(css, "scriptlet") {
		t.Errorf("wrong rules:\n%s", css)
	}
	css = pf.CSS("news.com", words)
	if !strings.Contains(css, ".sponsor{") || strings.Contains(css, ".ad-box{") {
		t.Errorf("news.com:\n%s", css)
	}
	if css = pf.CSS("shop.com", words); strings.Contains(css, ".promo") {
		t.Errorf("shop.com:\n%s", css)
	}
	if css = pf.CSS("example.de", nil); !strings.Contains(css, ".cookie-wall{") {
		t.Errorf("example.de:\n%s", css)
	}
	if css = pf.CSS("site.com", nil); !strings.Contains(css, "overflow: auto") {
		t.Errorf("site.com:\n%s", css)
	}
	if css = pf.CSS("plain.com", words); strings.Contains(css, ".ad-box") {
		t.Errorf("generichide:\n%s", css)
	}
	if css = pf.CSS("off.com", words); css != "" {
		t.Errorf("elemhide:\n%s", css)
	}
	// Words not on the page: their generic rules stay out.
	if css = pf.CSS("other.com", map[string]bool{}); strings.Contains(css, ".ad-box") {
		t.Errorf("unneeded generic rules:\n%s", css)
	}
}

func TestBadfilter(t *testing.T) {
	if unBadfilter("||ads.example.com^$script,badfilter") != "||ads.example.com^$script" ||
		unBadfilter("||x.com^$badfilter") != "||x.com^" || unBadfilter("||x.com^$script") != "" {
		t.Fatal("unBadfilter")
	}
	dir := t.TempDir()
	a, c := dir+"/a.txt", dir+"/b.txt"
	os.WriteFile(a, []byte("||cdn.example.com/lib/*$script\n||tracker.test^\n"), 0o644)
	os.WriteFile(c, []byte("||cdn.example.com/lib/*$script,badfilter\n||tracker.test^$badfilter\n"), 0o644)
	bad := badfilters([]string{a, c})
	pf := NewPageFilter()
	pf.bad = bad
	pf.AddFile(a)
	pf.AddFile(c)
	if pf.Blocked(&Request{URL: "https://cdn.example.com/lib/x.js", Host: "cdn.example.com", Type: tScript, PageHost: "site.test"}) {
		t.Fatal("cancelled page rule still blocks")
	}
	b := NewBlocklist()
	b.bad = bad
	b.AddFile(a)
	b.AddFile(c)
	if b.Blocked("tracker.test") {
		t.Fatal("cancelled server rule still blocks")
	}
}

func TestHasRules(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`site.test#?#div.card:has(> a[href*="/aclk?"])`)
	pf.AddLine(`site.test#?#div:contains(Sponsored)`)
	pf.AddLine(`other.test#?#.box:has(.ad)`)
	pf.AddLine(`other.test#@?#.box:has(.ad)`)
	css := pf.CSS("site.test", nil)
	if !strings.Contains(css, `div.card:has(> a[href*="/aclk?"]){display:none`) || strings.Contains(css, "contains") {
		t.Fatalf("site css: %q", css)
	}
	if c := pf.CSS("other.test", nil); strings.Contains(c, ".box") {
		t.Fatalf("exception ignored: %q", c)
	}
}

func TestPathExceptionsStayNarrow(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`@@||google.com/recaptcha/api2/$document`)
	pf.AddLine(`@@||whole.test^$document`)
	pf.AddLine(`@@||nohide.test^$elemhide`)
	pf.AddLine(`google.com##.cookie-box`)
	pf.AddLine(`whole.test##.ad`)
	pf.AddLine(`nohide.test##.ad`)
	if !strings.Contains(pf.CSS("www.google.com", nil), ".cookie-box") {
		t.Fatal("a path exception switched off the whole site")
	}
	if pf.CSS("whole.test", nil) != "" || pf.CSS("nohide.test", nil) != "" {
		t.Fatal("whole-site exceptions ignored")
	}
}

func TestBuiltinVideoAds(t *testing.T) {
	pf := NewPageFilter()
	if err := pf.AddFile("../../app/src/main/assets/builtin-blocklist.txt"); err != nil {
		t.Fatal(err)
	}
	ad := &Request{URL: "https://s.rotating-example.com/v1/vast.php?ts=1&idz=2&sub=0", Host: "s.rotating-example.com", Type: tXHR, ThirdParty: true, PageHost: "www.example.com"}
	if !pf.Blocked(ad) {
		t.Fatal("video ad request not blocked")
	}
	pop2 := &Request{URL: "https://s.rotating-example.com/v1/link.php?t=412&cat=&idzone=3614329&type=8&p=x", Host: "s.rotating-example.com", Type: tDocument, ThirdParty: true}
	if !pf.Blocked(pop2) {
		t.Fatal("pop-under tab with t= not blocked")
	}
	pop := &Request{URL: "https://s.rotating-example.com/v1/link.php?cat=&idzone=3614329&type=8&p=x", Host: "s.rotating-example.com", Type: tDocument, ThirdParty: true}
	if !pf.Blocked(pop) {
		t.Fatal("pop-under tab not blocked")
	}
	own := &Request{URL: "https://www.example.com/v1/vast.php?x=1", Host: "www.example.com", Type: tXHR, ThirdParty: false, PageHost: "www.example.com"}
	if pf.Blocked(own) {
		t.Fatal("first-party request blocked")
	}
}

func TestUBOStyleAndRemove(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine("example.com##body:style(overflow: auto !important;)")
	pf.AddLine("example.com##.promo:remove()")
	pf.AddLine("##.x:style(color: red)")
	pf.AddLine("example.com##.y:has-text(ad):style(color: red)")
	css := pf.CSS("example.com", nil)
	if !strings.Contains(css, "body { overflow: auto !important; }") || !strings.Contains(css, ".promo") {
		t.Fatal(css)
	}
	if strings.Contains(css, "color: red") {
		t.Fatal("generic or advanced :style used: " + css)
	}
}

func TestPopupRules(t *testing.T) {
	pf := NewPageFilter()
	for _, l := range []string{"&zoneid=*&direct=$popup", "|http*://*?$popup,third-party,domain=site.example", "||popads.example^$popup", "/v2/pop.php?$popup,domain=opener.example", "|https://$popup,third-party,domain=site.example", "|http*://www.$popup,domain=site.example"} {
		pf.AddLine(l)
	}
	pop := func(u, opener string) *Request {
		h := u[8:]
		if i := strings.IndexAny(h, "/?"); i >= 0 {
			h = h[:i]
		}
		return &Request{URL: u, Host: h, Type: tPopup, ThirdParty: true, PageHost: opener}
	}
	for _, c := range []struct {
		q    *Request
		want bool
	}{
		{pop("https://rot.example/x?a=1&zoneid=5&direct=1", "a.example"), true},
		{pop("https://popads.example/a", "a.example"), true},
		{pop("https://x.example/v2/pop.php?a=1", "opener.example"), true},
		{pop("https://x.example/v2/pop.php?a=1", "other.example"), false},
		{pop("https://news.example/story?id=1", "site.example"), false}, // too broad: skipped
		{pop("https://www.news.example/", "site.example"), false},
		// the page's own files never match pop-up rules
		{&Request{URL: "https://rot.example/x?a=1&zoneid=5&direct=1", Host: "rot.example", Type: tScript, ThirdParty: true, PageHost: "a.example"}, false},
	} {
		if got := pf.Blocked(c.q); got != c.want {
			t.Errorf("%s from %s: %v", c.q.URL, c.q.PageHost, got)
		}
	}
}

func TestRegexAndStyleRules(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`/^https?:\/\/[a-z]{10,}\.(top|xyz)\/\d{6,}\/\d{6,}\/[a-z]$/$media,third-party`)
	pf.AddLine(`/(?<=x)y/`) // look-behind: not readable here, skipped
	pf.AddLine(`example.com##.banner-spacer {max-height: 50px !important;}`)
	q := &Request{URL: "https://abcdefghijk.top/123456/654321/a", Host: "abcdefghijk.top", Type: tMedia, ThirdParty: true, PageHost: "site.example"}
	if !pf.Blocked(q) {
		t.Fatal("regex rule")
	}
	q.Type = tScript
	if pf.Blocked(q) {
		t.Fatal("regex rule ignores its type")
	}
	if css := pf.CSS("example.com", nil); !strings.Contains(css, ".banner-spacer {max-height: 50px !important;}") {
		t.Fatal(css)
	}
}

func TestProceduralRules(t *testing.T) {
	pf := NewPageFilter()
	for _, l := range []string{
		"example.com#?#div.card:has-text(Sponsored)",
		"example.com##.post:has(> span:contains(Ad)):upward(1)",
		"example.com#$?#.box:has-text(promo) { remove: true; }",
		"example.com##.x:has-text(/sponsor/i):style(opacity: 0 !important)",
		"#?#.everywhere:has-text(ad)",
		"other.com#?#.y:watch-attr(class)",
		"example.com##[data-x^=\"{a}\"]",
		"example.com#@?#div.card:has-text(Sponsored)",
		"sub.example.com#?#.z:contains(promo)",
	} {
		pf.AddLine(l)
	}
	js := pf.Scripts("example.com")
	for _, want := range []string{`".post:has(\u003e span:contains(Ad)):upward(1)","hide"`, `".box:has-text(promo)","remove"`, `".x:has-text(/sponsor/i)","style","opacity: 0 !important"`} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %s in %s", want, js)
		}
	}
	if strings.Contains(js, "div.card") {
		t.Error("exception ignored: " + js)
	}
	if strings.Contains(js, "everywhere") || strings.Contains(pf.Scripts("other.com"), "watch-attr") {
		t.Error("generic or unsupported advanced rule sent")
	}
	if !strings.Contains(pf.CSS("example.com", nil), `[data-x^="{a}"]`) {
		t.Error("braces inside quotes")
	}
	if !strings.Contains(pf.Scripts("sub.example.com"), "promo") {
		t.Error("subdomain rule")
	}
}

func TestDenyAllowAndPopunder(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine("*$script,3p,denyallow=gstatic.com|google.com,domain=site.example")
	pf.AddLine("*$popunder,3p,domain=pop.example")
	q := func(host string) *Request {
		return &Request{URL: "https://" + host + "/x.js", Host: host, Type: tScript, ThirdParty: true, PageHost: "site.example"}
	}
	if !pf.Blocked(q("ads.example")) || pf.Blocked(q("www.gstatic.com")) || pf.Blocked(q("google.com")) {
		t.Fatal("denyallow")
	}
}

func TestPopupScript(t *testing.T) {
	pf := NewPageFilter()
	for _, l := range []string{"/v1/link.php?*idzone=$document,popup", "&zoneid=*&direct=$popup", "||ads.example^$popup", "/pop.php?$popup,domain=one.example", "||t.co^$popup,domain=one.example"} {
		pf.AddLine(l)
	}
	js := pf.PopupScript("www.two.example")
	if strings.Contains(js, "pop\\\\.php") || strings.Contains(js, "ads") {
		t.Fatal("wrong rules for this site: " + js)
	}
	var list []string
	if err := json.Unmarshal([]byte(js), &list); err != nil || list[0] != "aspida-popups" {
		t.Fatal(js)
	}
	match := func(u string) bool {
		for _, e := range list[1:] {
			if regexp.MustCompile("(?i)" + e).MatchString(u) {
				return true
			}
		}
		return false
	}
	if !match("https://s.rot.example/v1/link.php?t=4&cat=&idzone=36&type=8") || !match("https://x.example/a?b=1&zoneid=5&direct=1") || match("https://news.example/story") {
		t.Fatal("patterns: " + js)
	}
	if !strings.Contains(pf.PopupScript("one.example"), "pop") || !strings.Contains(pf.PopupScript("one.example"), "t\\\\.co") {
		t.Fatal("site pop-up rules: " + pf.PopupScript("one.example"))
	}
}
