package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Runs a saved page through the page filter, for browser checks.
// ASPIDA_LISTS=dir ASPIDA_NAMES=a.txt,b.txt ASPIDA_HOST=host ASPIDA_PAGE_IN=in.html ASPIDA_PAGE_OUT=out.html
func TestFilterSitePage(t *testing.T) {
	dir, host, in, out := os.Getenv("ASPIDA_LISTS"), os.Getenv("ASPIDA_HOST"), os.Getenv("ASPIDA_PAGE_IN"), os.Getenv("ASPIDA_PAGE_OUT")
	if dir == "" || host == "" || in == "" || out == "" {
		t.Skip()
	}
	var files []string
	for _, n := range strings.Split(os.Getenv("ASPIDA_NAMES"), ",") {
		if n != "" {
			files = append(files, filepath.Join(dir, n))
		}
	}
	pf := NewPageFilter()
	pf.bad = badfilters(files)
	for _, f := range files {
		pf.AddFile(f)
	}
	body, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	removed := 0
	if rules := pf.htmlRulesFor(host); len(rules) > 0 {
		body, removed = filterHTML(body, rules)
	}
	calls := pf.Scripts(host)
	if calls != "" {
		js, _ := pageScript(calls)
		body = injectStyle(body, "<script id=\"aspida-js\">"+js+"</script>")
	}
	css := pf.CSS(host, pageWords(body))
	if css != "" {
		body = injectStyle(body, "<style id=\"aspida\">"+css+"</style>")
	}
	os.WriteFile(out, body, 0o644)
	os.WriteFile(out+".css", []byte(css), 0o644)
	t.Logf("removed %d, scripts %s", removed, calls)
}
