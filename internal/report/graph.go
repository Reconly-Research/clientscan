package report

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"clientscan/internal/model"
	"clientscan/internal/util"
)

type Paths struct {
	GraphJSON     string
	CriticalPNG   string
	ThirdPartyPNG string
	ExposurePNG   string
}

func Generate(baseDir string, result model.ScanResult) (Paths, error) {
	reportDir := filepath.Join(baseDir, "reports")
	if err := os.MkdirAll(reportDir, 0o755); err != nil {
		return Paths{}, err
	}
	if _, err := exec.LookPath("dot"); err != nil {
		return Paths{}, fmt.Errorf("graph rendering requires graphviz 'dot' binary in PATH")
	}

	master := buildMasterGraph(result)
	graphJSONPath := filepath.Join(reportDir, "report.graph.json")
	if err := writeJSON(graphJSONPath, master); err != nil {
		return Paths{}, err
	}

	critical := buildCriticalGraph(result)
	thirdParty := buildThirdPartyGraph(result)
	exposure := buildClientExposureGraph(result)

	criticalPNG := filepath.Join(reportDir, "report-graph-critical.png")
	thirdPartyPNG := filepath.Join(reportDir, "report-graph-thirdparty.png")
	exposurePNG := filepath.Join(reportDir, "report-graph-client-exposure.png")
	if err := renderGraphPNG(reportDir, "critical.dot", criticalPNG, "Critical Exposure Graph", critical); err != nil {
		return Paths{}, err
	}
	if err := renderGraphPNG(reportDir, "thirdparty.dot", thirdPartyPNG, "Third-Party and NPM Trust Graph", thirdParty); err != nil {
		return Paths{}, err
	}
	if err := renderGraphPNG(reportDir, "client-exposure.dot", exposurePNG, "Client Exposure Graph", exposure); err != nil {
		return Paths{}, err
	}

	return Paths{
		GraphJSON:     graphJSONPath,
		CriticalPNG:   criticalPNG,
		ThirdPartyPNG: thirdPartyPNG,
		ExposurePNG:   exposurePNG,
	}, nil
}

func buildMasterGraph(result model.ScanResult) model.GraphReport {
	nodeMap := map[string]model.GraphNode{}
	edgeMap := map[string]model.GraphEdge{}
	addNode := func(id, label, typ, risk string) {
		if _, ok := nodeMap[id]; !ok {
			nodeMap[id] = model.GraphNode{ID: id, Label: label, Type: typ, Risk: risk}
		}
	}
	addEdge := func(from, to, kind, risk, label string) {
		k := from + "|" + to + "|" + kind
		if _, ok := edgeMap[k]; !ok {
			edgeMap[k] = model.GraphEdge{From: from, To: to, Kind: kind, Risk: risk, Label: label}
		}
	}

	highRisk := 0
	for _, js := range result.Inventory.JSFiles {
		jsID := nodeID("js", js.URL)
		addNode(jsID, chooseLabel(js.SavedAs, js.URL), "js", "low")

		hasInternalAsset := len(js.InternalURLs) > 0 || len(js.APIURLs) > 0
		if (hasInternalAsset && (len(js.Secrets) > 0 || len(js.SourcemapURLs) > 0)) || len(js.IPDisclosures) > 0 {
			highRisk++
		}

		for _, s := range js.Secrets {
			id := nodeID("secret", s)
			addNode(id, trimLabel(s, 84), "secret", "critical")
			addEdge(jsID, id, "exposes_secret", "critical", "secret")
		}
		for _, s := range js.SourcemapURLs {
			id := nodeID("sourcemap", s)
			addNode(id, trimLabel(s, 84), "sourcemap", "high")
			addEdge(jsID, id, "has_sourcemap", "high", "sourcemap")
		}
		for _, u := range js.APIURLs {
			id := nodeID("api", u)
			addNode(id, trimLabel(u, 84), "api", "high")
			addEdge(jsID, id, "calls_api", "high", "api")
		}
		for _, u := range js.InternalURLs {
			id := nodeID("internal", u)
			addNode(id, trimLabel(u, 84), "internal", "medium")
			addEdge(jsID, id, "uses_internal", "medium", "internal")
		}
		for _, u := range js.ThirdPartyURLs {
			id := nodeID("thirdparty", u)
			addNode(id, trimLabel(u, 84), "thirdparty", "medium")
			addEdge(jsID, id, "calls_thirdparty", "medium", "third-party")
		}
		for _, ip := range js.IPDisclosures {
			id := nodeID("ip", ip)
			addNode(id, trimLabel(ip, 84), "ip", "critical")
			addEdge(jsID, id, "leaks_ip", "critical", "ip-leak")
		}
		for _, e := range js.Endpoints {
			id := nodeID("endpoint", e)
			addNode(id, trimLabel(e, 84), "endpoint", "medium")
			addEdge(jsID, id, "hits_endpoint", "medium", "endpoint")
		}
		for _, p := range js.NpmPackages {
			id := nodeID("npm", p)
			addNode(id, p, "npm", "low")
			addEdge(jsID, id, "uses_package", "low", "npm")
		}
	}

	nodes := make([]model.GraphNode, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	edges := make([]model.GraphEdge, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From == edges[j].From {
			if edges[i].To == edges[j].To {
				return edges[i].Kind < edges[j].Kind
			}
			return edges[i].To < edges[j].To
		}
		return edges[i].From < edges[j].From
	})

	return model.GraphReport{
		TargetURL:       result.Metadata.TargetURL,
		Domain:          result.Metadata.Domain,
		GeneratedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		Nodes:           nodes,
		Edges:           edges,
		HighRiskChains:  highRisk,
		ThirdPartyCount: len(result.Inventory.Summary.UniqueThirdPartyURLs),
		SecretCount:     len(result.Inventory.Summary.UniqueSecrets),
	}
}

func buildCriticalGraph(result model.ScanResult) model.GraphReport {
	type item struct {
		js    model.JSArtifact
		score int
	}
	items := make([]item, 0, len(result.Inventory.JSFiles))
	for _, js := range result.Inventory.JSFiles {
		hasInternalAsset := len(js.InternalURLs) > 0 || len(js.APIURLs) > 0
		hasSecuritySignal := len(js.Secrets) > 0 || len(js.SourcemapURLs) > 0 || len(js.IPDisclosures) > 0
		if !(hasSecuritySignal && (hasInternalAsset || len(js.IPDisclosures) > 0)) {
			continue
		}
		score := len(js.Secrets)*5 + len(js.SourcemapURLs)*3 + len(js.IPDisclosures)*4
		items = append(items, item{js: js, score: score})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].score > items[j].score })
	if len(items) > 28 {
		items = items[:28]
	}

	appID := "app:" + result.Metadata.Domain
	nodes := []model.GraphNode{{ID: appID, Label: result.Metadata.Domain, Type: "app", Risk: "low"}}
	edges := make([]model.GraphEdge, 0, 256)
	nodeSet := map[string]struct{}{appID: {}}
	addNode := func(id, label, typ, risk string) {
		if _, ok := nodeSet[id]; ok {
			return
		}
		nodeSet[id] = struct{}{}
		nodes = append(nodes, model.GraphNode{ID: id, Label: label, Type: typ, Risk: risk})
	}

	for _, it := range items {
		js := it.js
		jsID := nodeID("js", js.URL)
		addNode(jsID, chooseLabel(js.SavedAs, js.URL), "js", "medium")
		edges = append(edges, model.GraphEdge{From: appID, To: jsID, Kind: "critical_js", Risk: "high", Label: "critical-js"})

		for _, h := range limitStrings(extractInternalHostsForCritical(js, result.Metadata.Domain), 4) {
			id := nodeID("internal-host", h)
			addNode(id, h, "internal", "high")
			edges = append(edges, model.GraphEdge{From: jsID, To: id, Kind: "uses_internal", Risk: "high", Label: "internal-host"})
		}
		for _, s := range limitStrings(js.Secrets, 6) {
			id := nodeID("secret", s)
			addNode(id, trimLabel(s, 72), "secret", "critical")
			edges = append(edges, model.GraphEdge{From: jsID, To: id, Kind: "exposes_secret", Risk: "critical", Label: "secret"})
		}
		for _, sm := range limitStrings(js.SourcemapURLs, 3) {
			id := nodeID("sourcemap", sm)
			addNode(id, trimLabel(sm, 72), "sourcemap", "high")
			edges = append(edges, model.GraphEdge{From: jsID, To: id, Kind: "has_sourcemap", Risk: "high", Label: "sourcemap"})
		}
		for _, ip := range limitStrings(js.IPDisclosures, 4) {
			id := nodeID("ip", ip)
			addNode(id, trimLabel(ip, 72), "ip", "critical")
			edges = append(edges, model.GraphEdge{From: jsID, To: id, Kind: "leaks_ip", Risk: "critical", Label: "ip-leak"})
		}
	}

	if len(items) == 0 {
		msgID := nodeID("note", "no-critical")
		addNode(msgID, "No critical chains found by rule", "note", "low")
		edges = append(edges, model.GraphEdge{From: appID, To: msgID, Kind: "note", Risk: "low", Label: "note"})
	}

	return model.GraphReport{
		TargetURL:       result.Metadata.TargetURL,
		Domain:          result.Metadata.Domain,
		GeneratedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		Nodes:           nodes,
		Edges:           edges,
		HighRiskChains:  len(items),
		ThirdPartyCount: len(result.Inventory.Summary.UniqueThirdPartyURLs),
		SecretCount:     len(result.Inventory.Summary.UniqueSecrets),
	}
}

func buildThirdPartyGraph(result model.ScanResult) model.GraphReport {
	appID := "app:" + result.Metadata.Domain
	nodes := []model.GraphNode{{ID: appID, Label: result.Metadata.Domain, Type: "app", Risk: "low"}}
	edges := make([]model.GraphEdge, 0, 256)
	nodeSet := map[string]struct{}{appID: {}}
	addNode := func(id, label, typ, risk string) {
		if _, ok := nodeSet[id]; ok {
			return
		}
		nodeSet[id] = struct{}{}
		nodes = append(nodes, model.GraphNode{ID: id, Label: label, Type: typ, Risk: risk})
	}

	domainCount := map[string]int{}
	for _, u := range result.Inventory.Summary.UniqueThirdPartyURLs {
		d := hostFromURL(u)
		if d == "" {
			d = u
		}
		domainCount[d]++
	}
	pkgCount := map[string]int{}
	for _, p := range result.Inventory.Summary.UniqueNpmPackages {
		pkgCount[p]++
	}

	domains := topKeys(domainCount, 35)
	for _, d := range domains {
		id := nodeID("thirdparty", d)
		addNode(id, d, "thirdparty", "medium")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "calls_thirdparty", Risk: "medium", Label: fmt.Sprintf("%dx", domainCount[d])})
	}
	pkgs := topKeys(pkgCount, 40)
	for _, p := range pkgs {
		id := nodeID("npm", p)
		addNode(id, p, "npm", "low")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "uses_package", Risk: "low", Label: "npm"})
	}

	return model.GraphReport{
		TargetURL:       result.Metadata.TargetURL,
		Domain:          result.Metadata.Domain,
		GeneratedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		Nodes:           nodes,
		Edges:           edges,
		HighRiskChains:  0,
		ThirdPartyCount: len(result.Inventory.Summary.UniqueThirdPartyURLs),
		SecretCount:     len(result.Inventory.Summary.UniqueSecrets),
	}
}

func buildClientExposureGraph(result model.ScanResult) model.GraphReport {
	appID := "app:" + result.Metadata.Domain
	nodes := []model.GraphNode{{ID: appID, Label: result.Metadata.Domain, Type: "app", Risk: "low"}}
	edges := make([]model.GraphEdge, 0, 512)
	nodeSet := map[string]struct{}{appID: {}}
	addNode := func(id, label, typ, risk string) {
		if _, ok := nodeSet[id]; ok {
			return
		}
		nodeSet[id] = struct{}{}
		nodes = append(nodes, model.GraphNode{ID: id, Label: label, Type: typ, Risk: risk})
	}

	for _, s := range limitStrings(result.Inventory.Summary.UniqueSecrets, 45) {
		id := nodeID("secret", s)
		addNode(id, trimLabel(s, 70), "secret", "critical")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "exposes_secret", Risk: "critical", Label: "secret"})
	}
	for _, a := range limitStrings(result.Inventory.Summary.UniqueAPIURLs, 40) {
		id := nodeID("api", a)
		addNode(id, trimLabel(a, 70), "api", "high")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "calls_api", Risk: "high", Label: "api"})
	}
	for _, e := range limitStrings(result.Inventory.Summary.UniqueEndpoints, 40) {
		id := nodeID("endpoint", e)
		addNode(id, trimLabel(e, 70), "endpoint", "medium")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "hits_endpoint", Risk: "medium", Label: "endpoint"})
	}
	for _, d := range limitStrings(uniqueDomains(result.Inventory.Summary.UniqueThirdPartyURLs), 35) {
		id := nodeID("thirdparty", d)
		addNode(id, d, "thirdparty", "medium")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "calls_thirdparty", Risk: "medium", Label: "third-party"})
	}
	for _, ip := range limitStrings(result.Inventory.Summary.UniqueIPDisclosures, 30) {
		id := nodeID("ip", ip)
		addNode(id, trimLabel(ip, 70), "ip", "critical")
		edges = append(edges, model.GraphEdge{From: appID, To: id, Kind: "leaks_ip", Risk: "critical", Label: "ip-leak"})
	}

	return model.GraphReport{
		TargetURL:       result.Metadata.TargetURL,
		Domain:          result.Metadata.Domain,
		GeneratedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		Nodes:           nodes,
		Edges:           edges,
		HighRiskChains:  0,
		ThirdPartyCount: len(result.Inventory.Summary.UniqueThirdPartyURLs),
		SecretCount:     len(result.Inventory.Summary.UniqueSecrets),
	}
}

func renderGraphPNG(reportDir, dotFilename, pngPath, title string, graph model.GraphReport) error {
	dotPath := filepath.Join(reportDir, dotFilename)
	if err := os.WriteFile(dotPath, []byte(toDOT(title, graph)), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("dot", "-Tpng", dotPath, "-o", pngPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("render %s: %v (%s)", pngPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func toDOT(title string, graph model.GraphReport) string {
	var b strings.Builder
	b.WriteString("digraph G {\n")
	rootID := appRootID(graph)
	b.WriteString(`  graph [layout=twopi, root="` + escapeDOT(rootID) + `", bgcolor="#0b1220", fontname="Helvetica", fontsize=18, labelloc=t, label="` + escapeDOT(title) + `", pad=0.5, nodesep=0.48, ranksep=1.2, overlap=false, splines=true, concentrate=true];` + "\n")
	b.WriteString(`  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=11, color="#334155", fontcolor="#e2e8f0", penwidth=1.2];` + "\n")
	b.WriteString(`  edge [color="#64748b", penwidth=1.2, arrowsize=0.75, fontname="Helvetica", fontsize=10, fontcolor="#cbd5e1"];` + "\n")

	for _, n := range graph.Nodes {
		fill := nodeColor(n.Type)
		shape := nodeShape(n.Type)
		b.WriteString(fmt.Sprintf(`  "%s" [label="%s", fillcolor="%s", shape="%s"];`+"\n", escapeDOT(n.ID), escapeDOT(trimLabel(n.Label, 80)), fill, shape))
	}
	for _, e := range graph.Edges {
		b.WriteString(fmt.Sprintf(`  "%s" -> "%s" [label="%s", color="%s"];`+"\n", escapeDOT(e.From), escapeDOT(e.To), escapeDOT(trimLabel(chooseLabel(e.Label, e.Kind), 24)), edgeColor(e.Risk)))
	}
	b.WriteString("}\n")
	return b.String()
}

func nodeColor(typ string) string {
	switch typ {
	case "app":
		return "#1e3a8a"
	case "secret":
		return "#7f1d1d"
	case "api":
		return "#0c4a6e"
	case "endpoint":
		return "#155e75"
	case "thirdparty":
		return "#78350f"
	case "npm":
		return "#4c1d95"
	case "internal":
		return "#14532d"
	case "sourcemap":
		return "#7c2d12"
	case "ip":
		return "#991b1b"
	case "note":
		return "#334155"
	default:
		return "#1e293b"
	}
}

func nodeShape(typ string) string {
	switch typ {
	case "app":
		return "oval"
	case "secret":
		return "hexagon"
	case "api":
		return "component"
	case "thirdparty":
		return "folder"
	case "npm":
		return "tab"
	case "sourcemap":
		return "note"
	case "ip":
		return "octagon"
	default:
		return "box"
	}
}

func edgeColor(risk string) string {
	switch strings.ToLower(risk) {
	case "critical":
		return "#ef4444"
	case "high":
		return "#f97316"
	case "medium":
		return "#eab308"
	default:
		return "#94a3b8"
	}
}

func nodeID(kind, value string) string {
	sum := sha1.Sum([]byte(kind + "::" + value))
	return kind + ":" + hex.EncodeToString(sum[:])[:12]
}

func chooseLabel(preferred, fallback string) string {
	if strings.TrimSpace(preferred) != "" {
		return preferred
	}
	return fallback
}

func trimLabel(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func escapeDOT(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ").Replace(s)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func limitStrings(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	return in[:max]
}

func topKeys(m map[string]int, max int) []string {
	type kv struct {
		k string
		v int
	}
	all := make([]kv, 0, len(m))
	for k, v := range m {
		all = append(all, kv{k: k, v: v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v == all[j].v {
			return all[i].k < all[j].k
		}
		return all[i].v > all[j].v
	})
	out := make([]string, 0, len(all))
	for _, x := range all {
		out = append(out, x.k)
		if len(out) >= max {
			break
		}
	}
	return out
}

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

func uniqueDomains(urls []string) []string {
	set := map[string]struct{}{}
	for _, u := range urls {
		d := hostFromURL(u)
		if d == "" {
			continue
		}
		set[d] = struct{}{}
	}
	return util.MapKeysSorted(set)
}

func extractInternalHostsForCritical(js model.JSArtifact, domain string) []string {
	set := map[string]struct{}{}
	for _, raw := range append(append([]string{}, js.InternalURLs...), js.APIURLs...) {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if h == "" {
			continue
		}
		if h == domain || strings.HasSuffix(h, "."+domain) || net.ParseIP(h) != nil {
			set[h] = struct{}{}
		}
	}
	if len(set) == 0 && (len(js.InternalURLs) > 0 || len(js.APIURLs) > 0) {
		set["internal-paths"] = struct{}{}
	}
	return util.MapKeysSorted(set)
}

func appRootID(g model.GraphReport) string {
	for _, n := range g.Nodes {
		if n.Type == "app" {
			return n.ID
		}
	}
	if len(g.Nodes) > 0 {
		return g.Nodes[0].ID
	}
	return "root"
}
