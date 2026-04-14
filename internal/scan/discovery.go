package scan

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

func discoverJSURLs(html string, base *url.URL) []string {
	matches := regexp.MustCompile(`(?i)<script[^>]*src=["']([^"']+)["'][^>]*>`).FindAllStringSubmatch(html, -1)
	set := map[string]struct{}{}
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		raw := strings.TrimSpace(m[1])
		if raw == "" {
			continue
		}
		abs := normalizeURL(raw, base)
		if abs == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(abs), ".js") && !strings.Contains(strings.ToLower(abs), "javascript") {
			continue
		}
		set[abs] = struct{}{}
	}

	all := make([]string, 0, len(set))
	for u := range set {
		all = append(all, u)
	}
	sort.Strings(all)
	return all
}

func normalizeURL(raw string, base *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	p, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if p.IsAbs() {
		return p.String()
	}
	return base.ResolveReference(p).String()
}
