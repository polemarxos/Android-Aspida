package engine

import (
	"os"
	"testing"
)

// Writes a test page with Aspida's page scripts for the browser test (ASPIDA_SC_OUT=dir).
func TestWriteScriptletPage(t *testing.T) {
	out := os.Getenv("ASPIDA_SC_OUT")
	if out == "" {
		t.Skip()
	}
	pf := NewPageFilter()
	for _, l := range []string{
		`localhost#%#//scriptlet('trusted-click-element', '#cookie-dialog button.reject')`,
		`localhost##+js(set-cookie, CookieConsent, false)`,
		`localhost#%#//scriptlet('trusted-set-cookie', 'tracking', 'no-$now$', '1year')`,
		`localhost#%#//scriptlet('set-local-storage-item', 'consentGiven', 'false')`,
		`localhost#%#//scriptlet('abort-on-property-read', 'adblockDetector')`,
		`localhost#%#//scriptlet('abort-current-inline-script', 'checkAds', 'detect-me')`,
		`localhost#%#//scriptlet('set-constant', 'config.ads.enabled', 'false')`,
		`localhost##+js(nostif, showAdblockWall)`,
		`localhost#%#//scriptlet('prevent-addEventListener', 'load', 'adPopup')`,
		`localhost#%#//scriptlet('remove-class', 'no-scroll', 'body')`,
		`localhost#%#//scriptlet('json-prune', 'adPlacements playerAds')`,
		`localhost#%#//scriptlet('prevent-fetch', '/ads/')`,
		`localhost##+js(no-xhr-if, /ads/)`,
		`localhost#%#//scriptlet('prevent-window-open')`,
		`localhost#%#//scriptlet('remove-node-text', '#text', 'Sponsored text')`,
	} {
		pf.AddLine(l)
	}
	js, _ := pageScript(pf.Scripts("localhost"))
	page := `<!doctype html><html><head><title>t</title></head>
<body class="no-scroll">
<div id="cookie-dialog"><button class="reject" onclick="window.rejected=true">Reject all</button></div>
<div id="txt">Sponsored text</div>
<script>
window.results = {};
try { window.results.aopr = (window.adblockDetector, 'not aborted'); } catch (e) { window.results.aopr = 'aborted'; }
window.checkAds = 1;
</script>
<script>/* detect-me */ try { window.checkAds; window.results.acis = 'not aborted'; } catch (e) { window.results.acis = 'aborted'; }</script>
<script>window.results.acisOther = (window.checkAds === 1) ? 'works' : 'broken';</script>
<script>
window.config = { ads: { enabled: true } };
window.results.setConstant = window.config.ads.enabled;
window.results.wall = 'no';
setTimeout(function showAdblockWall() { window.results.wall = 'shown'; }, 10);
setTimeout(function fine() { window.results.timer = 'ran'; }, 10);
window.addEventListener('load', function adPopup() { window.results.popup = 'shown'; });
window.addEventListener('load', function normal() { window.results.load = 'ran'; });
window.results.pruned = JSON.stringify(JSON.parse('{"video":1,"adPlacements":[1],"playerAds":[2]}'));
fetch('/ads/x.json').then(r => r.text()).then(t => window.results.fetch = t);
var x = new XMLHttpRequest(); x.open('GET', '/ads/y.json'); x.onload = () => window.results.xhr = 'blocked:' + x.status + ':' + x.responseText; x.send();
window.results.open = String(window.open('https://ads.example/') && 'fake');
</script>
</body></html>`
	page = string(injectStyle([]byte(page), "<script id=\"aspida-js\">"+js+"</script>"))
	os.WriteFile(out+"/index.html", []byte(page), 0o644)
}

func TestWriteCSPPage(t *testing.T) {
	out := os.Getenv("ASPIDA_SC_OUT")
	if out == "" {
		t.Skip()
	}
	pf := NewPageFilter()
	pf.AddLine(`localhost#%#//scriptlet('set-cookie', 'consent', 'false')`)
	js, hash := pageScript(pf.Scripts("localhost"))
	page := `<!doctype html><html><head></head><body><script>window.pageInline = true;</script></body></html>`
	page = string(injectStyle([]byte(page), "<script id=\"aspida-js\">"+js+"</script>"))
	os.WriteFile(out+"/csp.html", []byte(page), 0o644)
	os.WriteFile(out+"/csp.header", []byte(addSource("default-src 'self'", "script", " '"+hash+"'")), 0o644)
}
