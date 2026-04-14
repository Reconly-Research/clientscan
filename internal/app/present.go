package app

import (
	"fmt"
	"os"

	"github.com/charmbracelet/lipgloss"
	lgtable "github.com/charmbracelet/lipgloss/table"

	"clientscan/internal/model"
	"clientscan/internal/output"
)

func PrintSummary(result model.ScanResult, paths output.Paths) {
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39")).Render("clientscan summary")
	headerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("24")).Padding(0, 1)
	cellStyle := lipgloss.NewStyle().Padding(0, 1)
	oddRowStyle := lipgloss.NewStyle().Background(lipgloss.Color("236"))

	rows := [][]string{
		{"Target", result.Metadata.TargetURL},
		{"Domain", result.Metadata.Domain},
		{"JS URLs discovered", fmt.Sprintf("%d", result.Metadata.JSURLCount)},
		{"JS files downloaded", fmt.Sprintf("%d", result.DownloadedJS)},
		{"JS files failed", fmt.Sprintf("%d", result.FailedJS)},
		{"Total endpoints", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueEndpoints))},
		{"Total URLs", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueURLs))},
		{"Third-party URLs", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueThirdPartyURLs))},
		{"API URLs", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueAPIURLs))},
		{"Internal URLs", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueInternalURLs))},
		{"IP disclosures", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueIPDisclosures))},
		{"Total secrets", fmt.Sprintf("%d", len(result.Inventory.Summary.UniqueSecrets))},
		{"Secret rules loaded", fmt.Sprintf("%t", result.Metadata.SecretRulesLoaded)},
		{"Secret rules", fmt.Sprintf("%d", result.Metadata.SecretRuleCount)},
		{"PII rules", fmt.Sprintf("%d", result.Metadata.PIIRuleCount)},
		{"Sourcemaps", fmt.Sprintf("%d", result.Metadata.SourcemapCount)},
		{"Rebuilt source files", fmt.Sprintf("%d", result.Metadata.RebuiltFileCount)},
		{"Elapsed", result.Elapsed.String()},
		{"Inventory", paths.Inventory},
		{"Metadata", paths.Metadata},
		{"Graph JSON", paths.GraphJSON},
		{"Graph Critical PNG", paths.GraphCriticalPNG},
		{"Graph ThirdParty PNG", paths.GraphThirdPartyPNG},
		{"Graph Exposure PNG", paths.GraphExposurePNG},
	}

	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, title)
	fmt.Fprintln(
		os.Stdout,
		lgtable.New().
			Border(lipgloss.NormalBorder()).
			BorderStyle(lipgloss.NewStyle().Foreground(lipgloss.Color("240"))).
			Headers("Metric", "Value").
			Rows(rows...).
			StyleFunc(func(row, col int) lipgloss.Style {
				if row == 0 {
					return headerStyle
				}
				style := cellStyle
				if row%2 == 0 {
					style = style.Inherit(oddRowStyle)
				}
				if col == 0 {
					return style.Bold(true)
				}
				return style
			}),
	)
}
