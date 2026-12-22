package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Lists only for apps: they block for apps and unfiltered browsers, never for browsers whose
// pages Aspida filters, and their exceptions don't undo blocks from uBlock's lists.
func TestAppsOnlyLists(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.txt")
	app := filepath.Join(dir, "app.txt")
	os.WriteFile(base, []byte("||ads.example^\n"), 0o644)
	os.WriteFile(app, []byte("||telemetry.example^\n||sdk.example^\n@@||ads.example^\n@@||ok.sdk.example^\n"), 0o644)

	caJS, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	var ca struct{ Cert, Key string }
	json.Unmarshal([]byte(caJS), &ca)
	cfg, _ := json.Marshal(map[string]any{"cert": ca.Cert, "key": ca.Key})
	if err := SetHTTPS(string(cfg)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetHTTPS(`{}`); appList.Store(nil); pageFilter.Store(nil) })
	n, err := LoadBlocklist(fmt.Sprintf(`{"files":[%q],"appFiles":[%q],"allow":["sdk.example"],"pages":true}`, base, app))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 { // ads.example + telemetry.example (sdk.example is allowed by the user)
		t.Fatalf("count %d", n)
	}
	const browser, other = 10500, 10600
	SetOptions(fmt.Sprintf(`{"adblock":true,"sni":true,"dns":["127.0.0.1"],"https":true,"browsers":[%d]}`, browser))
	for _, c := range []struct {
		uid  int
		name string
		want bool
	}{
		{other, "telemetry.example", true},
		{other, "x.telemetry.example", true},
		{browser, "telemetry.example", false}, // filtered browser: uBlock's lists only
		{browser, "ads.example", true},
		{other, "ads.example", true},  // the apps list's exception doesn't undo uBlock's block
		{other, "sdk.example", false}, // the user's own "allow" applies to it too
	} {
		if got := blockedFor(c.uid, c.name); got != c.want {
			t.Errorf("blockedFor(%d, %s) = %v, want %v", c.uid, c.name, got, c.want)
		}
	}
	if !Blocked("telemetry.example") {
		t.Error("the app's domain test should see the apps list")
	}
	// Without HTTPS filtering every browser gets the apps list too.
	SetOptions(`{"adblock":true,"sni":true,"dns":["127.0.0.1"]}`)
	if !blockedFor(browser, "telemetry.example") {
		t.Error("unfiltered browser should get the apps list")
	}
}
