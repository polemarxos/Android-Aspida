package engine

import (
	"embed"
	"path"
	"strconv"
	"strings"
)

// Stand-in files ("$redirect=…" in the lists): instead of nothing, a blocked request gets a
// harmless file of the right kind, so pages that wait for it (a video player waiting for its ad
// system, a page waiting for its analytics) carry on. Aspida's own versions, written for it.

//go:embed redirects
var redirectFS embed.FS

type standIn struct {
	ctype string
	body  []byte
}

// standInAlias maps the names lists use to Aspida's files (or to a built-in empty answer).
var standInAlias = map[string]string{
	// empty answers
	"noopjs": "noop.js", "noop.js": "noop.js", "blank-js": "noop.js", "noopjs.js": "noop.js",
	"nooptext": "noop.txt", "noop.txt": "noop.txt", "blank-text": "noop.txt", "empty": "empty",
	"noopcss": "noop.css", "noop.css": "noop.css", "blank-css": "noop.css",
	"noopjson": "noop.json", "noop.json": "noop.json",
	"noopframe": "noop.html", "noop.html": "noop.html", "blank-html": "noop.html",
	"noopvast-2.0": "noopvast-2.0.xml", "noop-vast2.xml": "noopvast-2.0.xml",
	"noopvast-3.0": "noopvast-3.0.xml", "noop-vast3.xml": "noopvast-3.0.xml",
	"noopvast-4.0": "noopvast-4.0.xml", "noop-vast4.xml": "noopvast-4.0.xml",
	"noopvmap-1.0": "noop-vmap1.0.xml", "noop-vmap1.0.xml": "noop-vmap1.0.xml",
	// pictures and media
	"1x1.gif": "1x1.gif", "1x1-transparent.gif": "1x1.gif", "1x1-transparent-gif": "1x1.gif",
	"2x2.png": "2x2.png", "2x2-transparent.png": "2x2.png", "2x2-transparent-png": "2x2.png",
	"3x2.png": "3x2.png", "3x2-transparent.png": "3x2.png", "3x2-transparent-png": "3x2.png",
	"32x32.png": "32x32.png", "32x32-transparent.png": "32x32.png", "32x32-transparent-png": "32x32.png",
	"noopmp3-0.1s": "noop-0.1s.mp3", "noop-0.1s.mp3": "noop-0.1s.mp3", "blank-mp3": "noop-0.1s.mp3",
	"noopmp4-1s": "noop-1s.mp4", "noop-1s.mp4": "noop-1s.mp4", "blank-mp4": "noop-1s.mp4",
	// stand-ins for known scripts
	"google-ima.js": "google-ima.js", "google-ima3": "google-ima.js",
	"googlesyndication_adsbygoogle.js": "googlesyndication_adsbygoogle.js", "googlesyndication.com/adsbygoogle.js": "googlesyndication_adsbygoogle.js", "googlesyndication-adsbygoogle": "googlesyndication_adsbygoogle.js",
	"googletagservices_gpt.js": "googletagservices_gpt.js", "googletagservices.com/gpt.js": "googletagservices_gpt.js", "googletagservices-gpt": "googletagservices_gpt.js",
	"google-analytics_analytics.js": "google-analytics_analytics.js", "google-analytics.com/analytics.js": "google-analytics_analytics.js", "googleanalytics-analytics": "google-analytics_analytics.js",
	"google-analytics_ga.js": "google-analytics_analytics.js", "google-analytics.com/ga.js": "google-analytics_analytics.js", "googleanalytics-ga": "google-analytics_analytics.js",
	"googletagmanager_gtm.js": "googletagmanager_gtm.js", "googletagmanager.com/gtm.js": "googletagmanager_gtm.js", "googletagmanager-gtm": "googletagmanager_gtm.js",
	"amazon_apstag.js": "amazon_apstag.js", "amazon-adsystem.com/aax2/apstag.js": "amazon_apstag.js", "amazon-apstag": "amazon_apstag.js",
	"fingerprint2.js": "fingerprint2.js", "fingerprintjs2": "fingerprint2.js",
	"fuckadblock.js-3.2.0": "fuckadblock.js", "fuckadblock.js": "fuckadblock.js", "nobab2.js": "fuckadblock.js", "nobab.js": "fuckadblock.js",
	"prebid-ads.js": "prebid-ads.js", "prebid-ads": "prebid-ads.js",
	"popads.net.js": "popads.js", "popads.net": "popads.js", "popads.js": "popads.js",
	"chartbeat.js": "chartbeat.js", "static.chartbeat.com/chartbeat.js": "chartbeat.js",
	"scorecardresearch_beacon.js": "scorecardresearch_beacon.js", "scorecardresearch.com/beacon.js": "scorecardresearch_beacon.js", "scorecardresearch-beacon": "scorecardresearch_beacon.js",
	"outbrain-widget.js": "outbrain-widget.js", "widgets.outbrain.com/outbrain.js": "outbrain-widget.js",
	"doubleclick_instream_ad_status.js": "doubleclick_instream_ad_status.js", "doubleclick.net/instream/ad_status.js": "doubleclick_instream_ad_status.js",
}

// standInName turns a list's "redirect=name:10" into Aspida's file name and the priority.
// "none" (turn stand-ins off) gives "". Unknown names stay as they are (they get the usual
// empty answer).
func standInName(v string) (string, int) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "abp-resource:"))
	prio := 0
	if i := strings.LastIndexByte(v, ':'); i >= 0 {
		if n, err := strconv.Atoi(v[i+1:]); err == nil {
			v, prio = v[:i], n
		}
	}
	if v == "none" {
		return "", prio
	}
	if a, ok := standInAlias[strings.ToLower(v)]; ok {
		return a, prio
	}
	return v, prio
}

var standInTypes = map[string]string{
	".js": "application/javascript", ".txt": "text/plain", ".css": "text/css", ".json": "application/json",
	".html": "text/html; charset=utf-8", ".xml": "application/xml", ".gif": "image/gif", ".png": "image/png",
	".mp3": "audio/mpeg", ".mp4": "video/mp4",
}

// standInFile gives a stand-in by Aspida's file name.
func standInFile(name string, reqType int) (standIn, bool) {
	switch name {
	case "noop.txt", "noop.css", "noop.json", "empty":
		body := []byte{}
		if name == "noop.json" {
			body = []byte("{}")
		}
		ct := standInTypes[path.Ext(name)]
		if name == "empty" {
			ct = "text/plain"
			switch reqType {
			case tScript:
				ct = "application/javascript"
			case tStyle:
				ct = "text/css"
			}
		}
		return standIn{ct, body}, true
	case "1x1.gif":
		return standIn{"image/gif", transparentGIF}, true
	}
	body, err := redirectFS.ReadFile("redirects/" + name)
	if err != nil {
		return standIn{}, false
	}
	return standIn{standInTypes[path.Ext(name)], body}, true
}

// StandIn gives the stand-in the lists ask for when this (blocked) request is answered.
func (pf *PageFilter) StandIn(q *Request) (standIn, bool) {
	rs := pf.Mods(q, "redirect")
	if len(rs) == 0 {
		return standIn{}, false
	}
	best := rs[0]
	for _, r := range rs[1:] {
		if r.mod.prio > best.mod.prio {
			best = r
		}
	}
	return standInFile(best.mod.value, q.Type)
}
