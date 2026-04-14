package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"clientscan/internal/model"
	"clientscan/internal/util"
)

func rebuildAndExtractFromSourceMap(client *http.Client, smURL, rebuiltDir string) (int, []string, error) {
	body, _, err := fetchBody(client, smURL)
	if err != nil {
		return 0, nil, err
	}

	var sm model.SourceMap
	if err := json.Unmarshal([]byte(body), &sm); err != nil {
		return 0, nil, fmt.Errorf("invalid sourcemap json: %w", err)
	}
	if len(sm.Sources) == 0 {
		return 0, nil, errors.New("sourcemap has no sources")
	}

	pkgSet := map[string]struct{}{}
	count := 0
	for i, src := range sm.Sources {
		if src == "" {
			continue
		}
		if pkg := extractPackageFromSourcePath(src); pkg != "" {
			pkgSet[pkg] = struct{}{}
		}
		safe := util.SanitizeSourcePath(src)
		if safe == "" {
			safe = fmt.Sprintf("source_%03d.js", i+1)
		}
		target := filepath.Join(rebuiltDir, safe)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			continue
		}

		var content string
		if i < len(sm.SourcesContent) && sm.SourcesContent[i] != "" {
			content = sm.SourcesContent[i]
		} else {
			content = fmt.Sprintf("// Source listed but content missing in sourcemap: %s\n", src)
		}

		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			continue
		}

		for _, pkg := range extractNPMPackages(content) {
			if pkg != "" {
				pkgSet[pkg] = struct{}{}
			}
		}
		count++
	}

	return count, util.MapKeysSorted(pkgSet), nil
}

func extractPackageFromSourcePath(src string) string {
	src = strings.TrimSpace(src)
	if src == "" {
		return ""
	}

	idx := strings.LastIndex(src, "node_modules/")
	if idx < 0 {
		return ""
	}
	rest := src[idx+len("node_modules/"):]
	rest = strings.TrimPrefix(rest, "./")
	rest = strings.TrimPrefix(rest, "../")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		return ""
	}
	return normalizePackageName(rest)
}
