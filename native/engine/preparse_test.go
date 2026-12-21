package engine

import (
	"strings"
	"testing"
)

func TestListIf(t *testing.T) {
	for c, want := range map[string]bool{"env_mobile": true, "!env_mobile": false, "env_firefox": false,
		"ext_ublock && !ext_ubol": true, "env_safari || env_mobile": true, "!(env_chromium || env_firefox)": true} {
		if condTrue(c) != want {
			t.Error(c)
		}
	}
	pf := NewPageFilter()
	pf.AddReader(strings.NewReader("!#if env_safari\nexample.com##.safari\n!#else\nexample.com##.other\n!#endif\n!#if env_mobile\nexample.com##.mobile\n!#endif\nexample.com##.all"))
	css := pf.CSS("example.com", nil)
	if strings.Contains(css, ".safari") || !strings.Contains(css, ".other") || !strings.Contains(css, ".mobile") || !strings.Contains(css, ".all") {
		t.Fatal(css)
	}
	b := NewBlocklist()
	b.AddReader(strings.NewReader("!#if env_firefox\n||ff.example^\n!#endif\n||ok.example^"))
	if b.Blocked("ff.example") || !b.Blocked("ok.example") {
		t.Fatal("blocklist !#if")
	}
}
