package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDbgSite(t *testing.T) {
	dir, host := os.Getenv("ASPIDA_LISTS"), os.Getenv("ASPIDA_HOST")
	if dir == "" || host == "" {
		t.Skip()
	}
	var files []string
	for _, n := range []string{"adguard-dns.txt", "ag-mobile.txt", "easylist.txt", "easyprivacy.txt", "ag-tracking.txt", "ag-cookies.txt", "fanboy-cookie.txt", "ag-base.txt"} {
		files = append(files, filepath.Join(dir, n))
	}
	pf := NewPageFilter()
	pf.bad = badfilters(files)
	for _, f := range files {
		pf.AddFile(f)
	}
	t.Log("scripts:", strings.ReplaceAll(pf.Scripts(host), "],[", "]\n["))
	for _, r := range pf.htmlRulesFor(host) {
		t.Log("html:", r.text)
	}
	css := pf.CSS(host, nil)
	for _, l := range strings.Split(css, "\n") {
		if strings.Contains(l, ":has(") {
			t.Log("has:", l)
		}
	}
	t.Logf("site css lines: %d", strings.Count(css, "\n"))
}
