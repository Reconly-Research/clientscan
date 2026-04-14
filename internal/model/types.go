package model

import "time"

const Version = "0.1.0"

type Config struct {
	TargetURL   string
	OutRoot     string
	Timeout     time.Duration
	Verbose     bool
	Quiet       bool
	MaskSecrets bool
}

type ScanMetadata struct {
	TargetURL         string              `json:"target_url"`
	Domain            string              `json:"domain"`
	ScannedAtUTC      string              `json:"scanned_at_utc"`
	StatusCode        int                 `json:"status_code"`
	ResponseHeaders   map[string][]string `json:"response_headers"`
	DetectedTech      []string            `json:"detected_technology"`
	JSURLCount        int                 `json:"js_url_count"`
	JSDownloadedCount int                 `json:"js_downloaded_count"`
	SecretRulesLoaded bool                `json:"secret_rules_loaded"`
	SecretRuleCount   int                 `json:"secret_rule_count"`
	PIIRuleCount      int                 `json:"pii_rule_count"`
	SourcemapCount    int                 `json:"sourcemap_count"`
	RebuiltFileCount  int                 `json:"rebuilt_file_count"`
}

type JSInventory struct {
	TargetURL   string       `json:"target_url"`
	Domain      string       `json:"domain"`
	GeneratedAt string       `json:"generated_at_utc"`
	JSFiles     []JSArtifact `json:"js_files"`
	Summary     Summary      `json:"summary"`
}

type JSArtifact struct {
	URL              string   `json:"url"`
	SavedAs          string   `json:"saved_as"`
	SHA1             string   `json:"sha1"`
	SizeBytes        int      `json:"size_bytes"`
	Endpoints        []string `json:"endpoints"`
	URLs             []string `json:"urls"`
	RoutePaths       []string `json:"route_paths,omitempty"`
	ExternalLinks    []string `json:"external_links,omitempty"`
	ThirdPartyURLs   []string `json:"third_party_urls,omitempty"`
	APIURLs          []string `json:"api_urls,omitempty"`
	InternalURLs     []string `json:"internal_urls,omitempty"`
	IPDisclosures    []string `json:"ip_disclosures,omitempty"`
	SourcePaths      []string `json:"source_paths,omitempty"`
	DroppedURLSample []string `json:"dropped_url_sample,omitempty"`
	EnvVars          []string `json:"env_vars"`
	Secrets          []string `json:"secrets"`
	SourcemapURLs    []string `json:"sourcemap_urls"`
	NpmPackages      []string `json:"npm_packages"`
	GraphQLEndpoints []string `json:"graphql_endpoints"`
	Errors           []string `json:"errors,omitempty"`
}

type Summary struct {
	UniqueEndpoints        []string `json:"unique_endpoints"`
	UniqueURLs             []string `json:"unique_urls"`
	UniqueRoutePaths       []string `json:"unique_route_paths,omitempty"`
	UniqueExternalLinks    []string `json:"unique_external_links,omitempty"`
	UniqueThirdPartyURLs   []string `json:"unique_third_party_urls,omitempty"`
	UniqueAPIURLs          []string `json:"unique_api_urls,omitempty"`
	UniqueInternalURLs     []string `json:"unique_internal_urls,omitempty"`
	UniqueIPDisclosures    []string `json:"unique_ip_disclosures,omitempty"`
	UniqueSourcePaths      []string `json:"unique_source_paths,omitempty"`
	UniqueEnvVars          []string `json:"unique_env_vars"`
	UniqueSecrets          []string `json:"unique_secrets"`
	UniqueSourcemapURLs    []string `json:"unique_sourcemap_urls"`
	UniqueNpmPackages      []string `json:"unique_npm_packages"`
	UniqueGraphQLEndpoints []string `json:"unique_graphql_endpoints"`
}

type SourceMap struct {
	Version        int      `json:"version"`
	File           string   `json:"file"`
	SourceRoot     string   `json:"sourceRoot"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

type GraphNode struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Type  string `json:"type"`
	Risk  string `json:"risk,omitempty"`
}

type GraphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Kind  string `json:"kind"`
	Risk  string `json:"risk,omitempty"`
	Label string `json:"label,omitempty"`
}

type GraphReport struct {
	TargetURL       string      `json:"target_url"`
	Domain          string      `json:"domain"`
	GeneratedAtUTC  string      `json:"generated_at_utc"`
	Nodes           []GraphNode `json:"nodes"`
	Edges           []GraphEdge `json:"edges"`
	HighRiskChains  int         `json:"high_risk_chains"`
	ThirdPartyCount int         `json:"third_party_count"`
	SecretCount     int         `json:"secret_count"`
}

type ScanResult struct {
	BaseDir      string
	Inventory    JSInventory
	Metadata     ScanMetadata
	ResponseDir  string
	RebuiltDir   string
	Elapsed      time.Duration
	FailedJS     int
	DownloadedJS int
}
