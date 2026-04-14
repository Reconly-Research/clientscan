package scan

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"clientscan/internal/util"
)

var (
	httpURLRegex = regexp.MustCompile(`https?://[^"'\s)]+`)
	relURLRegex  = regexp.MustCompile(`(?m)(?:"|')(/[^"'\s]{2,})(?:"|')`)

	fetchEndpointRegex       = regexp.MustCompile(`(?i)\bfetch\(\s*['"]([^'"\s][^'"]*)['"]`)
	axiosMethodEndpointRegex = regexp.MustCompile(`(?i)\baxios\.(?:get|post|put|patch|delete|head|options)\(\s*['"]([^'"\s][^'"]*)['"]`)
	xhrOpenEndpointRegex     = regexp.MustCompile(`(?i)\.open\(\s*['"][A-Z]+['"]\s*,\s*['"]([^'"\s][^'"]*)['"]`)
	objectURLRegex           = regexp.MustCompile(`(?i)\burl\s*:\s*['"]([^'"\s][^'"]*)['"]`)

	envAccessRegex = regexp.MustCompile(`(?m)(?:process\.env\.([A-Z0-9_]+)|import\.meta\.env\.([A-Z0-9_]+)|(?:window\.)?(?:__ENV__|ENV)\.([A-Z0-9_]+)|["']([A-Z][A-Z0-9_]{2,})["']\s*:)`)
	graphqlRegex   = regexp.MustCompile(`(?i)(https?://[^"'\s]+/graphql|/graphql(?:/[a-zA-Z0-9_-]+)?)`)
	sourcemapRegex = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s]+)`)

	npmImportRegex  = regexp.MustCompile(`(?m)(?:from\s+['"]([^'"./][^'" ]*)['"]|require\(['"]([^'"./][^'"]*)['"]\))`)
	npmNodeModRegex = regexp.MustCompile(`node_modules/([@a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?)`)
	npmPkgNameRegex = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
)

type urlSignals struct {
	NetworkURLs []string
	RoutePaths  []string
	External    []string
	ThirdParty  []string
	API         []string
	Internal    []string
	IPLeaks     []string
	SourcePaths []string
	Dropped     []string
}

func extractURLSignals(body, targetHost string) urlSignals {
	networkSet := map[string]struct{}{}
	routeSet := map[string]struct{}{}
	externalSet := map[string]struct{}{}
	thirdPartySet := map[string]struct{}{}
	apiSet := map[string]struct{}{}
	internalSet := map[string]struct{}{}
	ipLeakSet := map[string]struct{}{}
	sourceSet := map[string]struct{}{}
	droppedSet := map[string]struct{}{}

	candidates := make([]string, 0, 256)
	candidates = append(candidates, httpURLRegex.FindAllString(body, -1)...)
	for _, m := range relURLRegex.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			candidates = append(candidates, m[1])
		}
	}

	for _, raw := range candidates {
		c, ok := normalizeCandidateURL(raw)
		if !ok {
			addDropped(droppedSet, raw)
			continue
		}

		if looksLikeSourcePath(c) {
			sourceSet[c] = struct{}{}
			continue
		}

		if strings.HasPrefix(c, "http://") || strings.HasPrefix(c, "https://") {
			u, err := url.Parse(c)
			if err != nil || u.Host == "" {
				addDropped(droppedSet, c)
				continue
			}
			if !isValidAbsoluteURL(u) {
				addDropped(droppedSet, c)
				continue
			}
			if strings.Contains(u.Host, "$") || strings.Contains(c, "http://$") || strings.Contains(c, "https://$") {
				addDropped(droppedSet, c)
				continue
			}
			hostMatch := hostMatchesTarget(u, targetHost)
			if isIPDisclosureURL(u) {
				ipLeakSet[c] = struct{}{}
			}
			if isLikelyAPIPath(u.Path) {
				apiSet[c] = struct{}{}
				networkSet[c] = struct{}{}
			} else if hostMatch {
				internalSet[c] = struct{}{}
				networkSet[c] = struct{}{}
			} else {
				thirdPartySet[c] = struct{}{}
				externalSet[c] = struct{}{}
				networkSet[c] = struct{}{}
			}
			continue
		}

		if strings.HasPrefix(c, "//") {
			abs := "https:" + c
			u, err := url.Parse(abs)
			if err != nil || u.Host == "" {
				addDropped(droppedSet, c)
				continue
			}
			if !isValidAbsoluteURL(u) {
				addDropped(droppedSet, c)
				continue
			}
			hostMatch := hostMatchesTarget(u, targetHost)
			if isIPDisclosureURL(u) {
				ipLeakSet[abs] = struct{}{}
			}
			if isLikelyAPIPath(u.Path) {
				apiSet[abs] = struct{}{}
				networkSet[abs] = struct{}{}
			} else if hostMatch {
				internalSet[abs] = struct{}{}
				networkSet[abs] = struct{}{}
			} else {
				thirdPartySet[abs] = struct{}{}
				externalSet[abs] = struct{}{}
				networkSet[abs] = struct{}{}
			}
			continue
		}

		if strings.HasPrefix(c, "/") {
			if isLikelyRoutePath(c) {
				routeSet[c] = struct{}{}
				if isLikelyAPIPath(c) {
					apiSet[c] = struct{}{}
				} else {
					internalSet[c] = struct{}{}
				}
			} else {
				addDropped(droppedSet, c)
			}
			continue
		}

		addDropped(droppedSet, c)
	}

	return urlSignals{
		NetworkURLs: util.MapKeysSorted(networkSet),
		RoutePaths:  util.MapKeysSorted(routeSet),
		External:    util.MapKeysSorted(externalSet),
		ThirdParty:  util.MapKeysSorted(thirdPartySet),
		API:         util.MapKeysSorted(apiSet),
		Internal:    util.MapKeysSorted(internalSet),
		IPLeaks:     util.MapKeysSorted(ipLeakSet),
		SourcePaths: util.MapKeysSorted(sourceSet),
		Dropped:     util.MapKeysSorted(droppedSet),
	}
}

func addDropped(set map[string]struct{}, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	if len(v) > 120 {
		v = v[:120]
	}
	set[v] = struct{}{}
}

func normalizeCandidateURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "`\"'")
	if s == "" {
		return "", false
	}

	replacer := strings.NewReplacer(
		`\u0026`, "&",
		`\u003d`, "=",
		`\u003f`, "?",
		`\u002f`, "/",
		`\u003a`, ":",
		`\/`, "/",
	)
	s = replacer.Replace(s)

	if strings.ContainsAny(s, "<>{}|*") || strings.Contains(s, "\\n") || strings.Contains(s, "\\t") {
		return "", false
	}
	if strings.Contains(s, " ") || len(s) < 2 || len(s) > 2048 {
		return "", false
	}
	return s, true
}

func looksLikeSourcePath(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "/users/") ||
		strings.HasPrefix(lower, "c:/") ||
		strings.HasPrefix(lower, "file://") ||
		strings.Contains(lower, "\\users\\")
}

func isLikelyNetworkAbsoluteURL(u *url.URL, targetHost string) bool {
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	targetHost = strings.ToLower(strings.TrimSpace(targetHost))
	if targetHost != "" && (host == targetHost || strings.HasSuffix(host, "."+targetHost)) {
		return true
	}
	if strings.HasPrefix(host, "api.") || strings.Contains(host, ".api.") {
		return true
	}
	p := strings.ToLower(u.Path)
	if strings.Contains(p, "/api") || strings.Contains(p, "/graphql") || strings.Contains(p, "/v1/") || strings.Contains(p, "/v2/") {
		return true
	}
	return false
}

func hostMatchesTarget(u *url.URL, targetHost string) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	targetHost = strings.ToLower(strings.TrimSpace(targetHost))
	if host == "" || targetHost == "" {
		return false
	}
	return host == targetHost || strings.HasSuffix(host, "."+targetHost)
}

func isLikelyAPIPath(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" {
		return false
	}
	if strings.Contains(p, "/graphql") || strings.Contains(p, "/api") {
		return true
	}
	if strings.Contains(p, "/v1/") || strings.Contains(p, "/v2/") || strings.Contains(p, "/v3/") {
		return true
	}
	return false
}

func isValidAbsoluteURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	if !utf8.ValidString(host) || !isASCII(host) {
		return false
	}
	if strings.Contains(host, "$") || strings.Contains(host, "_") {
		return false
	}

	// Reject placeholder/single-label hosts like "a", "x", "b".
	if net.ParseIP(host) == nil {
		if !strings.Contains(host, ".") {
			return false
		}
		if len(host) < 4 {
			return false
		}
		parts := strings.Split(host, ".")
		if len(parts) < 2 {
			return false
		}
		last := parts[len(parts)-1]
		if len(last) < 2 {
			return false
		}
	}
	return true
}

func isIPDisclosureURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(u.Hostname()))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func isLikelyRoutePath(s string) bool {
	if !strings.HasPrefix(s, "/") {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "/dev") || strings.HasPrefix(lower, "/proc") || strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/usr") || strings.HasPrefix(lower, "/home/") {
		return false
	}
	if strings.ContainsAny(s, "<>{}|*") || strings.Contains(s, "//:") {
		return false
	}
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			return true
		}
	}
	return false
}

func extractEndpoints(body, targetHost string) []string {
	set := map[string]struct{}{}
	collect := func(re *regexp.Regexp, group int) {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			if len(m) <= group {
				continue
			}
			candidate, ok := normalizeCandidateURL(m[group])
			if !ok {
				continue
			}
			if isLikelyEndpoint(candidate, targetHost) {
				set[candidate] = struct{}{}
			}
		}
	}

	collect(fetchEndpointRegex, 1)
	collect(axiosMethodEndpointRegex, 1)
	collect(xhrOpenEndpointRegex, 1)
	collect(objectURLRegex, 1)

	return util.MapKeysSorted(set)
}

func isLikelyEndpoint(candidate, targetHost string) bool {
	c := strings.TrimSpace(candidate)
	l := strings.ToLower(c)
	if l == "" {
		return false
	}

	badExact := map[string]struct{}{
		"get": {}, "post": {}, "put": {}, "patch": {}, "delete": {}, "head": {}, "options": {},
		"text/html": {}, "application/json": {},
	}
	if _, ok := badExact[l]; ok {
		return false
	}
	if looksLikeSourcePath(c) {
		return false
	}
	if strings.HasPrefix(c, "/") {
		return isLikelyRoutePath(c)
	}
	if strings.HasPrefix(c, "http://") || strings.HasPrefix(c, "https://") {
		u, err := url.Parse(c)
		if err != nil {
			return false
		}
		return isLikelyNetworkAbsoluteURL(u, targetHost)
	}
	return false
}

func extractEnvVars(body string) []string {
	out := make([]string, 0)
	for _, m := range envAccessRegex.FindAllStringSubmatch(body, -1) {
		for i := 1; i < len(m); i++ {
			candidate := strings.TrimSpace(m[i])
			if candidate == "" {
				continue
			}
			if isLikelyFrameworkEnvVar(candidate) {
				out = append(out, candidate)
			}
		}
	}
	return util.UniqueSorted(out)
}

func isLikelyFrameworkEnvVar(name string) bool {
	name = strings.ToUpper(strings.TrimSpace(name))
	if name == "" {
		return false
	}

	allowedExact := map[string]struct{}{
		"ENV":      {},
		"NODE_ENV": {},
	}
	if _, ok := allowedExact[name]; ok {
		return true
	}

	allowedPrefixes := []string{
		"NEXT_",
		"REACT_",
		"ANGULAR_",
		"NG_",
		"VITE_",
		"NUXT_",
		"VUE_APP_",
		"SVELTE_",
		"GATSBY_",
		"EXPO_PUBLIC_",
		"ASTRO_",
		"PUBLIC_",
	}
	for _, p := range allowedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func extractGraphQLEndpoints(body, jsURL string) []string {
	base, _ := url.Parse(jsURL)
	out := make([]string, 0)
	for _, m := range graphqlRegex.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			r := strings.TrimSpace(m[1])
			out = append(out, normalizeURL(r, base))
		}
	}
	return util.UniqueSorted(out)
}

func extractSourceMapURLs(body, jsURL string) []string {
	base, _ := url.Parse(jsURL)
	out := make([]string, 0)
	for _, m := range sourcemapRegex.FindAllStringSubmatch(body, -1) {
		if len(m) < 2 {
			continue
		}
		mapped := strings.TrimSpace(m[1])
		if mapped == "" {
			continue
		}
		out = append(out, normalizeURL(mapped, base))
	}
	return util.UniqueSorted(out)
}

func extractNPMPackages(body string) []string {
	set := map[string]struct{}{}
	for _, m := range npmImportRegex.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			if p := normalizePackageName(m[1]); p != "" {
				set[p] = struct{}{}
			}
		}
		if len(m) > 2 {
			if p := normalizePackageName(m[2]); p != "" {
				set[p] = struct{}{}
			}
		}
	}
	for _, m := range npmNodeModRegex.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			if p := normalizePackageName(m[1]); p != "" {
				set[p] = struct{}{}
			}
		}
	}
	return util.MapKeysSorted(set)
}

func normalizePackageName(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "`\"'")
	if raw == "" || strings.Contains(raw, "+") || strings.Contains(raw, "$") {
		return ""
	}
	parts := strings.Split(raw, "/")
	var pkg string
	if strings.HasPrefix(raw, "@") {
		if len(parts) < 2 {
			return ""
		}
		pkg = parts[0] + "/" + parts[1]
	} else {
		pkg = parts[0]
	}
	if !npmPkgNameRegex.MatchString(strings.ToLower(pkg)) {
		return ""
	}
	return pkg
}

func extractSecrets(body string, engine *secretEngine) []string {
	out := make([]string, 0, 32)
	if engine != nil {
		out = append(out, engine.Detect(body)...)
	}
	return util.UniqueSorted(out)
}

func detectTech(headers map[string][]string, html string) []string {
	found := map[string]struct{}{}
	for k, vals := range headers {
		lk := strings.ToLower(k)
		for _, v := range vals {
			lv := strings.ToLower(v)
			switch {
			case lk == "server" && strings.Contains(lv, "cloudflare"):
				found["Cloudflare"] = struct{}{}
			case lk == "x-powered-by" && strings.Contains(lv, "express"):
				found["Express"] = struct{}{}
			case lk == "x-powered-by" && strings.Contains(lv, "next"):
				found["Next.js"] = struct{}{}
			}
		}
	}

	lh := strings.ToLower(html)
	markers := map[string]string{
		"__next":        "Next.js",
		"webpack":       "Webpack",
		"vite":          "Vite",
		"window.__nuxt": "Nuxt",
		"apollo-client": "Apollo",
		"react":         "React",
		"angular":       "Angular",
		"vue":           "Vue",
		"svelte":        "Svelte",
		"graphql":       "GraphQL",
	}
	for needle, label := range markers {
		if strings.Contains(lh, needle) {
			found[label] = struct{}{}
		}
	}

	return util.MapKeysSorted(found)
}
