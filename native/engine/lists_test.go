package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRealLists checks the downloaded block lists (set ASPIDA_LISTS to a folder with them; the
// file names are the app's list ids). Skipped otherwise, so CI doesn't depend on the internet.
//
//	ASPIDA_LISTS=/tmp/lists go test -run TestRealLists -v ./engine/
func TestRealLists(t *testing.T) {
	dir := os.Getenv("ASPIDA_LISTS")
	if dir == "" {
		t.Skip("set ASPIDA_LISTS")
	}
	load := func(ids ...string) *Blocklist {
		b := NewBlocklist()
		for _, id := range ids {
			if err := b.AddFile(filepath.Join(dir, id+".txt")); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
		}
		return b
	}
	all := []string{"adguard-dns", "ag-base", "ag-mobile", "easylist", "ag-tracking", "easyprivacy",
		"ag-social", "fanboy-social", "ag-cookies", "ag-popups", "ag-appbanners", "fanboy-annoy", "fanboy-cookie"}
	for _, id := range all {
		b := load(id)
		t.Logf("%-14s %7d servers blocked, %5d allowed", id, b.Size(), len(b.allow))
	}

	categories := []struct {
		name  string
		lists []string
		must  []string
	}{
		{"Ads", []string{"adguard-dns", "ag-base", "ag-mobile", "easylist"}, []string{
			"doubleclick.net", "googleads.g.doubleclick.net", "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
			"adservice.google.com", "ib.adnxs.com", "static.criteo.net", "cdn.taboola.com", "widgets.outbrain.com",
			"aax.amazon-adsystem.com", "ads.yahoo.com", "d.applovin.com", "ms.applovin.com", "auction.unityads.unity3d.com",
			"ads.mopub.com", "api.mintegral.com", "sdk.inmobi.com", "live.chartboost.com", "ads.pubmatic.com",
			"securepubads.g.doubleclick.net", "an.facebook.com",
		}},
		{"Trackers", []string{"ag-tracking", "easyprivacy"}, []string{
			"google-analytics.com", "www.google-analytics.com", "ssl.google-analytics.com", "app-measurement.com",
			"sb.scorecardresearch.com", "api.mixpanel.com", "api2.amplitude.com", "api.segment.io", "script.hotjar.com",
			"t.appsflyer.com", "app.adjust.com", "data.flurry.com", "mc.yandex.ru", "bat.bing.com", "analytics.tiktok.com",
		}},
		{"Social widgets", []string{"ag-social", "fanboy-social"}, []string{
			"connect.facebook.net", "platform.twitter.com", "platform.linkedin.com", "s7.addthis.com",
		}},
		{"Annoyances", []string{"ag-cookies", "ag-popups", "ag-appbanners", "fanboy-annoy", "fanboy-cookie"}, []string{
			"cdn.cookielaw.org", "consent.cookiebot.com", "consentcdn.cookiebot.com", "app.usercentrics.eu",
			"sdk.privacy-center.org", "consent.trustarc.com", "cmp.quantcast.com",
		}},
	}
	for _, c := range categories {
		b := load(c.lists...)
		missed := 0
		for _, d := range c.must {
			if !b.Blocked(d) {
				missed++
				t.Logf("%s: NOT blocked: %s", c.name, d)
			}
		}
		t.Logf("%s: %d of %d test servers blocked", c.name, len(c.must)-missed, len(c.must))
	}

	// Everything selected together must leave these alone.
	b := load(all...)
	good := []string{
		"google.com", "www.google.com", "accounts.google.com", "play.googleapis.com", "android.clients.google.com",
		"play.google.com", "www.gstatic.com", "fonts.googleapis.com", "fonts.gstatic.com", "maps.googleapis.com",
		"www.youtube.com", "youtube.com", "m.youtube.com", "i.ytimg.com", "rr1---sn-4g5e6nzs.googlevideo.com",
		"mtalk.google.com", "firebaseinstallations.googleapis.com", "fcm.googleapis.com", "drive.google.com",
		"gmail.com", "mail.google.com", "www.facebook.com", "facebook.com", "graph.facebook.com", "instagram.com",
		"www.instagram.com", "i.instagram.com", "web.whatsapp.com", "g.whatsapp.net", "mmg.whatsapp.net",
		"twitter.com", "x.com", "api.x.com", "www.linkedin.com", "www.reddit.com", "telegram.org", "discord.com",
		"open.spotify.com", "api.spotify.com", "www.netflix.com", "www.amazon.com", "www.paypal.com", "github.com",
		"api.github.com", "raw.githubusercontent.com", "www.apple.com", "login.microsoftonline.com", "outlook.office365.com",
		"cloudflare.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "www.wikipedia.org", "en.wikipedia.org",
		"www.bbc.com", "www.skroutz.gr", "www.kathimerini.gr", "www.gov.gr", "www.eurobank.gr", "www.nbg.gr",
		"www.piraeusbank.gr", "www.alpha.gr", "www.cosmote.gr", "www.vodafone.gr", "api.revolut.com",
		"global.xiaomi.com", "account.xiaomi.com", "update.miui.com", "connectivitycheck.gstatic.com",
		"filters.adtidy.org", "adguardteam.github.io", "easylist.to",
	}
	for _, d := range good {
		if b.Blocked(d) {
			t.Errorf("must not be blocked: %s", d)
		}
	}
}

// TestRealPageRules loads the real lists for HTTPS filtering: size, speed and a few known cases.
func TestRealPageRules(t *testing.T) {
	dir := os.Getenv("ASPIDA_LISTS")
	if dir == "" {
		t.Skip("ASPIDA_LISTS not set")
	}
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	pf := NewPageFilter()
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	for _, f := range files {
		if strings.Contains(f, "adguard-dns") {
			continue
		}
		pf.AddFile(f)
	}
	load := time.Since(start)
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("%d network rules (%d generic), %d hiding rules, loaded in %v, %.1f MB",
		pf.Rules, len(pf.generic), pf.Hides, load, float64(after.HeapAlloc-before.HeapAlloc)/1e6)

	urls := []struct {
		url, page string
		typ       int
		third     bool
		want      bool
	}{
		{"https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "news.com", tScript, true, true},
		{"https://www.google-analytics.com/analytics.js", "news.com", tScript, true, true},
		{"https://static.hotjar.com/c/hotjar-123.js?sv=6", "news.com", tScript, true, true},
		{"https://browser.sentry-cdn.com/7.0.0/bundle.min.js", "news.com", tScript, true, true},
		{"https://d2wy8f7a9ursnm.cloudfront.net/v7/bugsnag.min.js", "news.com", tScript, true, false}, // blocked by name (DNS)
		{"https://adblock-tester.com/banners/ads/banner_ad.gif", "adblock-tester.com", tImage, false, true},
		{"https://www.wikipedia.org/static/images/logo.png", "wikipedia.org", tImage, false, false},
		{"https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js", "news.com", tScript, true, false},
		{"https://www.youtube.com/watch?v=abc", "youtube.com", tDocument, false, false},
	}
	for _, c := range urls {
		q := &Request{URL: c.url, Host: hostOf(c.url), Type: c.typ, ThirdParty: c.third, PageHost: c.page}
		if got := pf.Blocked(q); got != c.want {
			t.Errorf("%s: got %v", c.url, got)
		}
	}
	start = time.Now()
	n := 0
	for i := 0; i < 2000; i++ {
		for _, c := range urls {
			q := &Request{URL: c.url, Host: hostOf(c.url), Type: c.typ, ThirdParty: c.third, PageHost: c.page}
			pf.Blocked(q)
			n++
		}
	}
	t.Logf("%.1f µs per request", float64(time.Since(start).Microseconds())/float64(n))
	words := map[string]bool{"ad-banner": true, "adsbygoogle": true, "cookie-banner": true, "content": true}
	start = time.Now()
	css := pf.CSS("www.pornhub.com", words)
	t.Logf("pornhub.com: %d hiding rules, %v", strings.Count(css, "\n"), time.Since(start))
	if !strings.Contains(css, ".adsbygoogle") {
		t.Errorf("generic rule missing")
	}
}
