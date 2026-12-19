package engine

import (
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
