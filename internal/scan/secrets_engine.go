package scan

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"clientscan/internal/util"
	"gopkg.in/yaml.v3"
)

type secretRule struct {
	ID       string
	Name     string
	Category string
	RegexRaw string
	Regex    *regexp.Regexp
	Generic  bool
	PII      bool
	Keywords []string
}

type secretEngine struct {
	Rules      []secretRule
	MaskValues bool
}

func defaultRuleFiles() []string {
	secretPath := firstExistingPath(filepath.Join("db", "secrets.yaml"))
	piiPath := firstExistingPath(filepath.Join("db", "pii.yaml"))

	paths := make([]string, 0, 2)
	if secretPath != "" {
		paths = append(paths, secretPath)
	}
	if piiPath != "" {
		paths = append(paths, piiPath)
	}
	if len(paths) == 0 {
		// Fall back to the preferred db layout so error messages are explicit.
		return []string{
			filepath.Join("db", "secrets.yaml"),
			filepath.Join("db", "pii.yaml"),
		}
	}
	return paths
}

func newSecretEngine(paths []string, maskValues bool) (*secretEngine, error) {
	rules := make([]secretRule, 0, 256)
	for _, p := range paths {
		parsed, err := loadRulesFromYAML(p)
		if err != nil {
			return nil, err
		}
		rules = append(rules, parsed...)
	}
	if len(rules) == 0 {
		return nil, errors.New("no rules loaded from yaml files")
	}
	return &secretEngine{Rules: rules, MaskValues: maskValues}, nil
}

func loadRulesFromYAML(path string) ([]secretRule, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(b))
	if strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") || strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		return nil, fmt.Errorf("%s is HTML, expected YAML rule file", path)
	}

	var root interface{}
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	rules := make([]secretRule, 0, 128)
	collectRuleCandidates(root, path, &rules)
	if len(rules) == 0 {
		return nil, fmt.Errorf("no regex rules discovered in %s", path)
	}
	return rules, nil
}

func collectRuleCandidates(node interface{}, path string, out *[]secretRule) {
	switch t := node.(type) {
	case map[string]interface{}:
		r := ruleFromMap(t, path)
		if r != nil {
			*out = append(*out, *r)
		}
		for _, v := range t {
			collectRuleCandidates(v, path, out)
		}
	case []interface{}:
		for _, v := range t {
			collectRuleCandidates(v, path, out)
		}
	}
}

func ruleFromMap(m map[string]interface{}, path string) *secretRule {
	regex := firstNonEmpty(
		toString(m["regex"]),
		toString(m["pattern"]),
		toString(m["expression"]),
		toString(m["value"]),
	)
	if regex == "" {
		return nil
	}
	if len(regex) < 6 {
		return nil
	}

	compiled, err := regexp.Compile(regex)
	if err != nil {
		return nil
	}

	id := firstNonEmpty(toString(m["id"]), toString(m["name"]), toString(m["key"]), toString(m["title"]))
	if id == "" {
		id = "rule"
	}
	category := firstNonEmpty(toString(m["category"]), toString(m["type"]), toString(m["group"]))
	name := firstNonEmpty(toString(m["name"]), toString(m["description"]), id)

	lowerMeta := strings.ToLower(id + " " + name + " " + category + " " + regex)
	isPII := strings.Contains(strings.ToLower(path), "pii") || strings.Contains(lowerMeta, "pii")
	if isPII && isPhonePIIRule(lowerMeta) {
		return nil
	}
	if isPII && isNumericPIIRule(lowerMeta, regex) {
		return nil
	}
	// "Generic" should stay strict; broad "token/secret" labels exist in vendor-specific rules too.
	isGeneric := strings.Contains(lowerMeta, "generic")

	return &secretRule{
		ID:       sanitizeLabel(id),
		Name:     strings.TrimSpace(name),
		Category: strings.TrimSpace(category),
		RegexRaw: regex,
		Regex:    compiled,
		Generic:  isGeneric,
		PII:      isPII,
		Keywords: extractRuleKeywords(regex),
	}
}

func sanitizeLabel(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	v = strings.ReplaceAll(v, " ", "_")
	v = strings.ReplaceAll(v, "-", "_")
	v = strings.ReplaceAll(v, "/", "_")
	if v == "" {
		return "rule"
	}
	return v
}

func extractRuleKeywords(regex string) []string {
	re := regexp.MustCompile(`[A-Za-z][A-Za-z0-9_]{3,}`)
	matches := re.FindAllString(regex, -1)
	deny := map[string]struct{}{
		"http": {}, "https": {}, "token": {}, "secret": {}, "api": {}, "key": {}, "regex": {},
		"true": {}, "false": {}, "null": {}, "json": {},
	}
	set := map[string]struct{}{}
	for _, m := range matches {
		k := strings.ToLower(m)
		if _, bad := deny[k]; bad {
			continue
		}
		set[k] = struct{}{}
		if len(set) >= 4 {
			break
		}
	}
	return util.MapKeysSorted(set)
}

func (e *secretEngine) Detect(js string) []string {
	if e == nil {
		return nil
	}
	results := make([]string, 0, 32)
	seen := map[string]struct{}{}
	lower := strings.ToLower(js)

	for _, r := range e.Rules {
		if !prefilterByKeywords(lower, r.Keywords) {
			continue
		}
		matches := r.Regex.FindAllStringIndex(js, 4)
		for _, idx := range matches {
			if len(idx) < 2 {
				continue
			}
			m := strings.TrimSpace(js[idx[0]:idx[1]])
			if !isValidRuleMatch(r, m, js, idx[0], idx[1]) {
				continue
			}
			label := "secret"
			if r.PII {
				label = "pii"
			}
			value := m
			if e.MaskValues {
				value = maskSecretValue(m)
			}
			entry := fmt.Sprintf("%s:%s:%s", label, r.ID, value)
			if _, ok := seen[entry]; ok {
				continue
			}
			seen[entry] = struct{}{}
			results = append(results, entry)
		}
	}

	sort.Strings(results)
	return results
}

func prefilterByKeywords(lowerContent string, keywords []string) bool {
	if len(keywords) == 0 {
		return true
	}
	for _, k := range keywords {
		if strings.Contains(lowerContent, k) {
			return true
		}
	}
	return false
}

func isValidRuleMatch(rule secretRule, match, full string, start, end int) bool {
	if len(match) < 8 {
		return false
	}
	if len(match) > 220 {
		return false
	}
	if strings.ContainsAny(match, "\n\r\t") {
		return false
	}
	low := strings.ToLower(match)
	placeholderTerms := []string{"changeme", "example", "sample", "dummy", "test", "your_", "mysecret", "secret_here"}
	for _, t := range placeholderTerms {
		if strings.Contains(low, t) {
			return false
		}
	}

	ctx := jsContext(full, start, end, 90)
	if rule.PII {
		return isValidPIIMatch(match, ctx)
	}

	if rule.Generic {
		if len(match) < 16 {
			return false
		}
		if len(match) > 160 {
			return false
		}
		if strings.ContainsAny(match, "{}[](),; ") {
			return false
		}
		if !hasLetterAndDigit(match) {
			return false
		}
		if shannonEntropy(match) < 3.2 {
			return false
		}
		if !isLikelySecretJSContext(ctx) {
			return false
		}
		return true
	}

	// Non-generic secret rules must still look like real credential material.
	return isValidNonGenericSecretMatch(match, ctx)
}

func hasLetterAndDigit(s string) bool {
	hasL, hasD := false, false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasL = true
		}
		if r >= '0' && r <= '9' {
			hasD = true
		}
	}
	return hasL && hasD
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[rune]float64{}
	for _, r := range s {
		freq[r]++
	}
	var ent float64
	ln := float64(len(s))
	for _, c := range freq {
		p := c / ln
		ent -= p * math.Log2(p)
	}
	return ent
}

func jsContext(src string, start, end, window int) string {
	if start < 0 {
		start = 0
	}
	l := start - window
	if l < 0 {
		l = 0
	}
	r := end + window
	if r > len(src) {
		r = len(src)
	}
	return strings.ToLower(src[l:r])
}

func isLikelySecretJSContext(ctx string) bool {
	markers := []string{
		"apikey", "api_key", "secret", "token", "bearer", "authorization", "client_secret", "private_key", "password",
		"x-api-key", "setrequestheader", "process.env", "import.meta.env",
	}
	for _, m := range markers {
		if strings.Contains(ctx, m) {
			return true
		}
	}
	return false
}

func isLikelyPIIJSContext(ctx string) bool {
	markers := []string{
		"email", "phone", "mobile", "contact", "address", "postcode", "zipcode", "passport", "ssn", "tax", "aadhaar",
		"pan", "identity", "customer", "profile", "user", "first_name", "last_name", "dob", "birth",
	}
	for _, m := range markers {
		if strings.Contains(ctx, m) {
			return true
		}
	}
	return false
}

func isValidNonGenericSecretMatch(match, ctx string) bool {
	if !isLikelySecretJSContext(ctx) {
		return false
	}
	clean := strings.Trim(strings.TrimSpace(match), `"'`)
	if clean == "" {
		return false
	}
	if len(clean) > 180 {
		return false
	}
	if strings.Contains(clean, "function(") || strings.Contains(clean, "=>") || strings.Contains(clean, "return{") {
		return false
	}
	if strings.HasSuffix(clean, ":") || strings.HasSuffix(clean, "=") {
		return false
	}

	if idx := strings.IndexAny(clean, ":="); idx >= 0 {
		val := extractSecretValueCandidate(clean[idx+1:])
		if !isValidSecretValueCandidate(val) {
			return false
		}
		return true
	}

	// Allow raw token-like matches only if they are strong.
	val := extractSecretValueCandidate(clean)
	if !isValidSecretValueCandidate(val) {
		return false
	}
	return true
}

func isValidPIIMatch(match, ctx string) bool {
	clean := strings.Trim(strings.TrimSpace(match), `"'`)
	low := strings.ToLower(clean)
	if clean == "" {
		return false
	}
	if strings.Contains(low, "http://") || strings.Contains(low, "https://") || strings.Contains(low, "/") {
		return false
	}
	if !isLikelyPIIJSContext(ctx) {
		return false
	}
	if strings.HasSuffix(clean, ":") || strings.HasSuffix(clean, "=") {
		return false
	}
	if looksLikeHash(clean) {
		return false
	}
	if strings.Contains(clean, "@") {
		return emailLike(clean)
	}
	digits := digitCount(clean)
	if digits < 8 {
		return false
	}
	if len(clean) > 28 && digits < 10 {
		return false
	}
	return true
}

func looksLikeHash(s string) bool {
	s = strings.TrimSpace(s)
	hexOnly := true
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			continue
		}
		hexOnly = false
		break
	}
	if hexOnly && (len(s) == 32 || len(s) == 40 || len(s) == 64) {
		return true
	}
	return false
}

func emailLike(s string) bool {
	at := strings.Count(s, "@")
	if at != 1 {
		return false
	}
	parts := strings.Split(s, "@")
	if len(parts) != 2 {
		return false
	}
	return len(parts[0]) >= 2 && strings.Contains(parts[1], ".")
}

func digitCount(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}

func extractSecretValueCandidate(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"'`)
	if s == "" {
		return ""
	}
	i := 0
	for i < len(s) {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == '+' || ch == '/' || ch == '=' {
			i++
			continue
		}
		break
	}
	if i == 0 {
		return ""
	}
	return s[:i]
}

func isValidSecretValueCandidate(v string) bool {
	if len(v) < 8 || len(v) > 128 {
		return false
	}
	if strings.HasPrefix(strings.ToLower(v), "http") {
		return false
	}
	if !hasLetterAndDigit(v) {
		return false
	}
	return shannonEntropy(v) >= 2.7
}

func isPhonePIIRule(meta string) bool {
	phoneHints := []string{
		"phone",
		"mobile",
		"msisdn",
		"telephone",
		"fax",
		"contact_number",
	}
	for _, h := range phoneHints {
		if strings.Contains(meta, h) {
			return true
		}
	}
	return false
}

func isNumericPIIRule(meta, regex string) bool {
	numericHints := []string{
		"number",
		"passport",
		"isbn",
		"ssn",
		"tax",
		"identity",
		"identifier",
		"national",
		"dni",
		"bsn",
		"iban",
		"card",
		"aadhaar",
		"pan",
		"ipv4",
		"hash",
	}
	for _, h := range numericHints {
		if strings.Contains(meta, h) {
			return true
		}
	}

	// Heavy numeric regexes are considered number-oriented PII and are skipped.
	if strings.Count(regex, `\d`) >= 2 || strings.Count(regex, "[0-9]") >= 2 || strings.Count(regex, "{") >= 2 {
		return true
	}
	return false
}

func secretRuleCount(e *secretEngine) int {
	if e == nil {
		return 0
	}
	n := 0
	for _, r := range e.Rules {
		if !r.PII {
			n++
		}
	}
	return n
}

func piiRuleCount(e *secretEngine) int {
	if e == nil {
		return 0
	}
	n := 0
	for _, r := range e.Rules {
		if r.PII {
			n++
		}
	}
	return n
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

func toString(v interface{}) string {
	if v == nil {
		return ""
	}
	s, ok := v.(string)
	if ok {
		return s
	}
	return ""
}

func firstExistingPath(candidates ...string) string {
	for _, p := range candidates {
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func maskSecretValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	const edge = 4
	if len(v) <= edge*2 {
		return strings.Repeat("*", len(v))
	}
	return v[:edge] + strings.Repeat("*", len(v)-(edge*2)) + v[len(v)-edge:]
}
