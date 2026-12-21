package engine

import (
	"bufio"
	"os"
	"strings"
)

// $badfilter: a list can cancel a rule (its own or another list's) that broke sites, by repeating
// it with "badfilter" added. Those rules must not be used.

// unBadfilter gives the rule a "$badfilter" line cancels ("" if the line isn't one).
func unBadfilter(line string) string {
	line = strings.TrimSpace(line)
	i := strings.LastIndex(line, "$")
	if i < 0 || !strings.Contains(line[i:], "badfilter") {
		return ""
	}
	var keep []string
	found := false
	for _, o := range strings.Split(line[i+1:], ",") {
		if strings.TrimSpace(o) == "badfilter" {
			found = true
			continue
		}
		keep = append(keep, o)
	}
	if !found {
		return ""
	}
	if len(keep) == 0 {
		return line[:i]
	}
	return line[:i] + "$" + strings.Join(keep, ",")
}

// badfilters reads the cancelled rules from list files.
func badfilters(files []string) map[string]bool {
	bad := map[string]bool{}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if l := sc.Text(); strings.Contains(l, "badfilter") {
				if r := unBadfilter(l); r != "" {
					bad[r] = true
				}
			}
		}
		f.Close()
	}
	return bad
}
