package scan

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"clientscan/internal/logging"
	"clientscan/internal/model"
	"clientscan/internal/util"
)

type ProgressSink interface {
	Update(phase, meta string)
}

type Runner struct {
	logger   *logging.Logger
	progress ProgressSink
}

func NewRunner(logger *logging.Logger, progress ProgressSink) *Runner {
	return &Runner{logger: logger, progress: progress}
}

func (r *Runner) Run(cfg model.Config) (model.ScanResult, error) {
	if cfg.TargetURL == "" {
		return model.ScanResult{}, errors.New("missing required -url")
	}
	u, err := url.Parse(cfg.TargetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return model.ScanResult{}, fmt.Errorf("invalid -url: %s", cfg.TargetURL)
	}

	started := time.Now()
	domain := util.SanitizeDomain(u.Hostname())
	baseDir := filepath.Join(cfg.OutRoot, domain)
	responseDir := filepath.Join(baseDir, "response")
	rebuiltDir := filepath.Join(baseDir, "rebuilt")

	if err := os.MkdirAll(responseDir, 0o755); err != nil {
		return model.ScanResult{}, err
	}
	if err := os.MkdirAll(rebuiltDir, 0o755); err != nil {
		return model.ScanResult{}, err
	}

	r.logger.Info("scan started", "target", u.String(), "domain", domain)
	r.progress.Update("Fetching target HTML", "Requesting root page")

	client := &http.Client{Timeout: cfg.Timeout}
	htmlBody, resp, err := fetchBody(client, u.String())
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("fetch target page: %w", err)
	}

	jsURLs := discoverJSURLs(htmlBody, u)
	r.logger.Info("discovered js urls", "count", len(jsURLs))
	r.progress.Update("Discovering JavaScript assets", fmt.Sprintf("Found %d script URLs", len(jsURLs)))

	secretEngine, secErr := newSecretEngine(defaultRuleFiles(), cfg.MaskSecrets)
	if secErr != nil {
		r.logger.Error("secret rule loading failed", "reason", secErr.Error())
	}

	inventory := model.JSInventory{
		TargetURL:   u.String(),
		Domain:      domain,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		JSFiles:     make([]model.JSArtifact, 0, len(jsURLs)),
	}

	summarySets := newSummarySets()
	rebuiltFiles := 0
	sourcemapCount := 0
	failedJS := 0

	for i, jsURL := range jsURLs {
		r.progress.Update("Analyzing JavaScript assets", fmt.Sprintf("[%d/%d] %s", i+1, len(jsURLs), jsURL))
		artifact, rebuiltFromThis, sourcemapsFromThis := scanJS(client, jsURL, responseDir, rebuiltDir, i+1, domain, secretEngine)
		if len(artifact.Errors) > 0 {
			failedJS++
			r.logger.Debug("js analysis completed with warnings", "url", jsURL, "warnings", len(artifact.Errors))
		} else {
			r.logger.Debug("js analysis complete", "url", jsURL)
		}
		inventory.JSFiles = append(inventory.JSFiles, artifact)
		rebuiltFiles += rebuiltFromThis
		sourcemapCount += sourcemapsFromThis
		summarySets.add(artifact)
	}

	inventory.Summary = summarySets.toSummary()
	metadata := model.ScanMetadata{
		TargetURL:         u.String(),
		Domain:            domain,
		ScannedAtUTC:      time.Now().UTC().Format(time.RFC3339),
		StatusCode:        resp.StatusCode,
		ResponseHeaders:   resp.Header,
		DetectedTech:      detectTech(resp.Header, htmlBody),
		JSURLCount:        len(jsURLs),
		JSDownloadedCount: len(inventory.JSFiles) - failedJS,
		SecretRulesLoaded: secretEngine != nil,
		SecretRuleCount:   secretRuleCount(secretEngine),
		PIIRuleCount:      piiRuleCount(secretEngine),
		SourcemapCount:    sourcemapCount,
		RebuiltFileCount:  rebuiltFiles,
	}

	result := model.ScanResult{
		BaseDir:      baseDir,
		Inventory:    inventory,
		Metadata:     metadata,
		ResponseDir:  responseDir,
		RebuiltDir:   rebuiltDir,
		Elapsed:      time.Since(started),
		FailedJS:     failedJS,
		DownloadedJS: len(inventory.JSFiles) - failedJS,
	}
	return result, nil
}

func scanJS(client *http.Client, jsURL string, responseDir, rebuiltDir string, idx int, targetHost string, secretEngine *secretEngine) (model.JSArtifact, int, int) {
	artifact := model.JSArtifact{URL: jsURL}
	rebuiltCount := 0
	sourcemapCount := 0

	body, _, err := fetchBody(client, jsURL)
	if err != nil {
		artifact.Errors = append(artifact.Errors, fmt.Sprintf("download failed: %v", err))
		return artifact, rebuiltCount, sourcemapCount
	}

	hash := sha1.Sum([]byte(body))
	hashHex := hex.EncodeToString(hash[:])
	name := fmt.Sprintf("%03d_%s.js", idx, hashHex[:12])
	savedPath := filepath.Join(responseDir, name)
	if err := os.WriteFile(savedPath, []byte(body), 0o644); err != nil {
		artifact.Errors = append(artifact.Errors, fmt.Sprintf("save failed: %v", err))
		return artifact, rebuiltCount, sourcemapCount
	}

	artifact.SavedAs = filepath.Base(savedPath)
	artifact.SHA1 = hashHex
	artifact.SizeBytes = len(body)
	signals := extractURLSignals(body, targetHost)
	artifact.URLs = signals.NetworkURLs
	artifact.RoutePaths = signals.RoutePaths
	artifact.ExternalLinks = signals.External
	artifact.ThirdPartyURLs = signals.ThirdParty
	artifact.APIURLs = signals.API
	artifact.InternalURLs = signals.Internal
	artifact.IPDisclosures = signals.IPLeaks
	artifact.SourcePaths = signals.SourcePaths
	if len(signals.Dropped) > 25 {
		artifact.DroppedURLSample = signals.Dropped[:25]
	} else {
		artifact.DroppedURLSample = signals.Dropped
	}
	artifact.Endpoints = extractEndpoints(body, targetHost)
	artifact.EnvVars = extractEnvVars(body)
	artifact.Secrets = extractSecrets(body, secretEngine)
	artifact.SourcemapURLs = extractSourceMapURLs(body, jsURL)
	artifact.NpmPackages = extractNPMPackages(body)
	artifact.GraphQLEndpoints = extractGraphQLEndpoints(body, jsURL)

	for _, smURL := range artifact.SourcemapURLs {
		sourcemapCount++
		rebuilt, smPkgs, err := rebuildAndExtractFromSourceMap(client, smURL, rebuiltDir)
		if err != nil {
			artifact.Errors = append(artifact.Errors, fmt.Sprintf("sourcemap %s: %v", smURL, err))
			continue
		}
		rebuiltCount += rebuilt
		combined := append([]string{}, artifact.NpmPackages...)
		combined = append(combined, smPkgs...)
		artifact.NpmPackages = util.UniqueSorted(combined)
	}

	return artifact, rebuiltCount, sourcemapCount
}

type summarySets struct {
	endpoints map[string]struct{}
	urls      map[string]struct{}
	routes    map[string]struct{}
	external  map[string]struct{}
	thirdp    map[string]struct{}
	api       map[string]struct{}
	internal  map[string]struct{}
	ipdiscl   map[string]struct{}
	source    map[string]struct{}
	env       map[string]struct{}
	secrets   map[string]struct{}
	smaps     map[string]struct{}
	npm       map[string]struct{}
	graphql   map[string]struct{}
}

func newSummarySets() summarySets {
	return summarySets{
		endpoints: map[string]struct{}{},
		urls:      map[string]struct{}{},
		routes:    map[string]struct{}{},
		external:  map[string]struct{}{},
		thirdp:    map[string]struct{}{},
		api:       map[string]struct{}{},
		internal:  map[string]struct{}{},
		ipdiscl:   map[string]struct{}{},
		source:    map[string]struct{}{},
		env:       map[string]struct{}{},
		secrets:   map[string]struct{}{},
		smaps:     map[string]struct{}{},
		npm:       map[string]struct{}{},
		graphql:   map[string]struct{}{},
	}
}

func (s *summarySets) add(artifact model.JSArtifact) {
	for _, x := range artifact.Endpoints {
		s.endpoints[x] = struct{}{}
	}
	for _, x := range artifact.URLs {
		s.urls[x] = struct{}{}
	}
	for _, x := range artifact.RoutePaths {
		s.routes[x] = struct{}{}
	}
	for _, x := range artifact.ExternalLinks {
		s.external[x] = struct{}{}
	}
	for _, x := range artifact.ThirdPartyURLs {
		s.thirdp[x] = struct{}{}
	}
	for _, x := range artifact.APIURLs {
		s.api[x] = struct{}{}
	}
	for _, x := range artifact.InternalURLs {
		s.internal[x] = struct{}{}
	}
	for _, x := range artifact.IPDisclosures {
		s.ipdiscl[x] = struct{}{}
	}
	for _, x := range artifact.SourcePaths {
		s.source[x] = struct{}{}
	}
	for _, x := range artifact.EnvVars {
		s.env[x] = struct{}{}
	}
	for _, x := range artifact.Secrets {
		s.secrets[x] = struct{}{}
	}
	for _, x := range artifact.SourcemapURLs {
		s.smaps[x] = struct{}{}
	}
	for _, x := range artifact.NpmPackages {
		s.npm[x] = struct{}{}
	}
	for _, x := range artifact.GraphQLEndpoints {
		s.graphql[x] = struct{}{}
	}
}

func (s *summarySets) toSummary() model.Summary {
	return model.Summary{
		UniqueEndpoints:        util.MapKeysSorted(s.endpoints),
		UniqueURLs:             util.MapKeysSorted(s.urls),
		UniqueRoutePaths:       util.MapKeysSorted(s.routes),
		UniqueExternalLinks:    util.MapKeysSorted(s.external),
		UniqueThirdPartyURLs:   util.MapKeysSorted(s.thirdp),
		UniqueAPIURLs:          util.MapKeysSorted(s.api),
		UniqueInternalURLs:     util.MapKeysSorted(s.internal),
		UniqueIPDisclosures:    util.MapKeysSorted(s.ipdiscl),
		UniqueSourcePaths:      util.MapKeysSorted(s.source),
		UniqueEnvVars:          util.MapKeysSorted(s.env),
		UniqueSecrets:          util.MapKeysSorted(s.secrets),
		UniqueSourcemapURLs:    util.MapKeysSorted(s.smaps),
		UniqueNpmPackages:      util.MapKeysSorted(s.npm),
		UniqueGraphQLEndpoints: util.MapKeysSorted(s.graphql),
	}
}
