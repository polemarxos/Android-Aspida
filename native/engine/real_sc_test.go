package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRealScriptlets(t *testing.T) {
	dir := os.Getenv("ASPIDA_LISTS")
	if dir == "" {
		t.Skip()
	}
	var files []string
	for _, n := range []string{"adguard-dns.txt", "ag-mobile.txt", "easylist.txt", "easyprivacy.txt", "ag-tracking.txt", "ag-cookies.txt", "fanboy-cookie.txt", "ag-base.txt"} {
		files = append(files, filepath.Join(dir, n))
	}
	start := time.Now()
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	pf := NewPageFilter()
	pf.bad = badfilters(files)
	for _, f := range files {
		pf.AddFile(f)
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	t.Logf("loaded in %v, %d MB, scriptlets %d, hiding %d, rules %d", time.Since(start), (m1.HeapAlloc-m0.HeapAlloc)>>20, pf.Scriptlets, pf.Hides, pf.Rules)
	g := pf.Scripts("www.google.com")
	if !strings.Contains(g, "L2AGLb") {
		t.Fatalf("google cookie click missing: %s", g)
	}
	t.Logf("google: %d bytes of calls", len(g))
	for _, h := range []string{"www.youtube.com", "m.youtube.com", "www.pornhub.com", "www.bbc.com", "www.skroutz.gr"} {
		s := pf.Scripts(h)
		t.Logf("%s: %d calls", h, strings.Count(s, "],[")+map[bool]int{true: 1, false: 0}[s != ""])
	}
}
