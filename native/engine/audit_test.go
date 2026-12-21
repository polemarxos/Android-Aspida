package engine

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestAuditLists (ASPIDA_LISTS=dir): for every list, how many rules Aspida uses and why the rest
// are skipped.
func TestAuditLists(t *testing.T) {
	dir := os.Getenv("ASPIDA_LISTS")
	if dir == "" {
		t.Skip()
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	bad := badfilters(files)
	t.Logf("rules cancelled with $badfilter: %d", len(bad))
	total := map[string]int{}
	for _, f := range files {
		pf := NewPageFilter()
		pf.Skipped = map[string]int{}
		pf.bad = bad
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		rules := 0
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "" || l[0] == '!' || l[0] == '[' || strings.HasPrefix(l, "# ") || l == "#" {
				continue
			}
			rules++
			pf.AddLine(l)
		}
		fh.Close()
		var b strings.Builder
		fmt.Fprintf(&b, "\n== %s: %d rules; page rules used %d, hiding used %d", filepath.Base(f), rules, pf.Rules, pf.Hides)
		var keys []string
		for k := range pf.Skipped {
			keys = append(keys, k)
			total[k] += pf.Skipped[k]
		}
		sort.Slice(keys, func(i, j int) bool { return pf.Skipped[keys[i]] > pf.Skipped[keys[j]] })
		for _, k := range keys {
			fmt.Fprintf(&b, "\n   %6d  %s", pf.Skipped[k], k)
		}
		t.Log(b.String())
	}
}
