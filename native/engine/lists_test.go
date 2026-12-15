package engine

import (
	"os"
	"path/filepath"
	"testing"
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
