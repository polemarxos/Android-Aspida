package engine

import (
	"strings"
	"testing"
)

func TestHTMLFilter(t *testing.T) {
	pf := NewPageFilter()
	pf.AddLine(`site.test$$script[tag-content="adblock"]`)
	pf.AddLine(`site.test$$div[id="ad-"][class="banner"]`)
	pf.AddLine(`site.test$$script[src="tracker"][max-length="0"]`)
	pf.AddLine(`site.test$$iframe[wildcard="*ads*sponsor*"]`)
	pf.AddLine(`keep.site.test$@$script[tag-content="adblock"]`)
	page := `<html><head><script>var ok=1;</script><SCRIPT type="text/javascript">if(adblock){wall()}</SCRIPT>` +
		`<script src="/js/tracker.js"></script></head><body>` +
		`<div id="ad-top" class="x banner"><div>inner</div><p>ad</p></div><div id="content">keep</div>` +
		`<iframe src="//ads.test/sponsor/1"></iframe><iframe src="/video"></iframe></body></html>`
	out, n := filterHTML([]byte(page), pf.htmlRulesFor("site.test"))
	s := string(out)
	if n != 4 || strings.Contains(s, "adblock") || strings.Contains(s, "tracker") || strings.Contains(s, "ad-top") ||
		strings.Contains(s, "inner") || strings.Contains(s, "sponsor") {
		t.Fatalf("removed %d: %s", n, s)
	}
	if !strings.Contains(s, "var ok=1") || !strings.Contains(s, `<div id="content">keep</div>`) || !strings.Contains(s, `src="/video"`) {
		t.Fatalf("removed too much: %s", s)
	}
	if out, _ := filterHTML([]byte(page), pf.htmlRulesFor("keep.site.test")); !strings.Contains(string(out), "adblock") {
		t.Fatal("$@$ exception ignored")
	}
	if r := parseHTMLRule(`script[tag-content="a ""quoted"" b"]`); r == nil || r.attrs[0][1] != `a "quoted" b` {
		t.Fatalf("quotes: %+v", r)
	}
}

func TestHTMLContains(t *testing.T) {
	for _, c := range []struct {
		rule, page, gone string
	}{
		{`script:contains(consentKnown)`, `<p>a</p><script>var consentKnown=1</script><script>ok()</script>`, "consentKnown"},
		{`script:contains(/detect-?message/i)`, `<script>show("Detect-Message")</script><script>ok()</script>`, "Detect-Message"},
	} {
		r := parseHTMLRule(c.rule)
		if r == nil {
			t.Fatal("not understood: " + c.rule)
		}
		out, n := filterHTML([]byte(c.page), []*htmlRule{r})
		if n != 1 || strings.Contains(string(out), c.gone) || !strings.Contains(string(out), "ok()") {
			t.Errorf("%s: %d removed, %s", c.rule, n, out)
		}
	}
}
