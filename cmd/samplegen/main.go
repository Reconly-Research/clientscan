package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clientscan/internal/model"
	"clientscan/internal/output"
	"clientscan/internal/report"
)

func main() {
	base := filepath.Join("assets", "samples", "reconlylabs.local")
	if err := os.MkdirAll(base, 0o755); err != nil {
		panic(err)
	}

	result := model.ScanResult{
		BaseDir: base,
		Inventory: model.JSInventory{
			TargetURL:   "https://reconlylabs.local",
			Domain:      "reconlylabs.local",
			GeneratedAt: "2026-04-15T10:30:00Z",
			JSFiles: []model.JSArtifact{
				{
					URL:            "https://reconlylabs.local/static/js/main.abc123.js",
					SavedAs:        "001_main.abc123.js",
					SHA1:           "1111111111111111111111111111111111111111",
					SizeBytes:      426129,
					Endpoints:      []string{"/api/v1/auth/login", "/api/v1/users/me"},
					URLs:           []string{"https://reconlylabs.local/api/v1/auth/login", "https://api.stripe.com/v1/payment_intents"},
					RoutePaths:     []string{"/dashboard", "/settings/security"},
					ThirdPartyURLs: []string{"https://api.stripe.com/v1/payment_intents", "https://cdn.segment.com/analytics.js/v1/key/analytics.min.js"},
					APIURLs:        []string{"https://reconlylabs.local/api/v1/auth/login", "https://reconlylabs.local/api/v1/users/me"},
					InternalURLs:   []string{"https://reconlylabs.local/app/config"},
					IPDisclosures:  []string{"http://139.59.61.84:3001"},
					EnvVars:        []string{"NEXT_PUBLIC_API_BASE", "NODE_ENV"},
					Secrets:        []string{"secret:jwt_token:eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"},
					SourcemapURLs:  []string{"https://reconlylabs.local/static/js/main.abc123.js.map"},
					NpmPackages:    []string{"axios", "react", "@sentry/browser"},
				},
				{
					URL:            "https://reconlylabs.local/static/js/vendor.def456.js",
					SavedAs:        "002_vendor.def456.js",
					SHA1:           "2222222222222222222222222222222222222222",
					SizeBytes:      932017,
					Endpoints:      []string{"/api/v1/catalog/search"},
					URLs:           []string{"https://reconlylabs.local/api/v1/catalog/search", "https://fonts.googleapis.com/css?family=Inter"},
					RoutePaths:     []string{"/catalog", "/product/:id"},
					ThirdPartyURLs: []string{"https://fonts.googleapis.com/css?family=Inter", "https://www.googletagmanager.com/gtm.js?id=GTM-XXXX"},
					APIURLs:        []string{"https://reconlylabs.local/api/v1/catalog/search"},
					InternalURLs:   []string{"/assets/runtime-manifest.json"},
					EnvVars:        []string{"REACT_APP_RELEASE"},
					SourcemapURLs:  []string{"https://reconlylabs.local/static/js/vendor.def456.js.map"},
					NpmPackages:    []string{"lodash", "redux", "@reduxjs/toolkit"},
				},
			},
			Summary: model.Summary{
				UniqueEndpoints:        []string{"/api/v1/auth/login", "/api/v1/users/me", "/api/v1/catalog/search"},
				UniqueURLs:             []string{"https://reconlylabs.local/api/v1/auth/login", "https://reconlylabs.local/api/v1/users/me", "https://reconlylabs.local/api/v1/catalog/search", "https://api.stripe.com/v1/payment_intents"},
				UniqueRoutePaths:       []string{"/dashboard", "/settings/security", "/catalog", "/product/:id"},
				UniqueExternalLinks:    []string{"https://api.stripe.com/v1/payment_intents", "https://fonts.googleapis.com/css?family=Inter", "https://www.googletagmanager.com/gtm.js?id=GTM-XXXX"},
				UniqueThirdPartyURLs:   []string{"https://api.stripe.com/v1/payment_intents", "https://cdn.segment.com/analytics.js/v1/key/analytics.min.js", "https://fonts.googleapis.com/css?family=Inter", "https://www.googletagmanager.com/gtm.js?id=GTM-XXXX"},
				UniqueAPIURLs:          []string{"https://reconlylabs.local/api/v1/auth/login", "https://reconlylabs.local/api/v1/users/me", "https://reconlylabs.local/api/v1/catalog/search"},
				UniqueInternalURLs:     []string{"https://reconlylabs.local/app/config", "/assets/runtime-manifest.json"},
				UniqueIPDisclosures:    []string{"http://139.59.61.84:3001"},
				UniqueEnvVars:          []string{"NEXT_PUBLIC_API_BASE", "NODE_ENV", "REACT_APP_RELEASE"},
				UniqueSecrets:          []string{"secret:jwt_token:eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"},
				UniqueSourcemapURLs:    []string{"https://reconlylabs.local/static/js/main.abc123.js.map", "https://reconlylabs.local/static/js/vendor.def456.js.map"},
				UniqueNpmPackages:      []string{"axios", "react", "@sentry/browser", "lodash", "redux", "@reduxjs/toolkit"},
				UniqueGraphQLEndpoints: []string{},
			},
		},
		Metadata: model.ScanMetadata{
			TargetURL:         "https://reconlylabs.local",
			Domain:            "reconlylabs.local",
			ScannedAtUTC:      "2026-04-15T10:30:00Z",
			StatusCode:        200,
			ResponseHeaders:   map[string][]string{"server": {"nginx"}, "content-type": {"text/html; charset=utf-8"}},
			DetectedTech:      []string{"React", "Webpack"},
			JSURLCount:        2,
			JSDownloadedCount: 2,
			SecretRulesLoaded: true,
			SecretRuleCount:   210,
			PIIRuleCount:      40,
			SourcemapCount:    2,
			RebuiltFileCount:  18,
		},
		Elapsed:      3*time.Second + 420*time.Millisecond,
		DownloadedJS: 2,
		FailedJS:     0,
	}

	paths, err := output.Write(result)
	if err != nil {
		panic(err)
	}
	graphPaths, err := report.Generate(result.BaseDir, result)
	if err != nil {
		panic(err)
	}

	fmt.Println("Sample artifacts generated:")
	fmt.Println("  ", paths.Inventory)
	fmt.Println("  ", paths.Metadata)
	fmt.Println("  ", graphPaths.GraphJSON)
	fmt.Println("  ", graphPaths.CriticalPNG)
	fmt.Println("  ", graphPaths.ThirdPartyPNG)
	fmt.Println("  ", graphPaths.ExposurePNG)
}
