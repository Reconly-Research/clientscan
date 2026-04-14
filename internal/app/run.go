package app

import (
	"fmt"

	"clientscan/internal/logging"
	"clientscan/internal/model"
	"clientscan/internal/output"
	"clientscan/internal/report"
	"clientscan/internal/scan"
	"clientscan/internal/ui"
)

func Run(cfg model.Config, logger *logging.Logger) (model.ScanResult, output.Paths, error) {
	progress := ui.NewProgress(true)
	defer progress.Done()

	runner := scan.NewRunner(logger, progress)
	result, err := runner.Run(cfg)
	if err != nil {
		return model.ScanResult{}, output.Paths{}, err
	}

	progress.Update("Writing output artifacts", "Generating metadata.json and jsinventory.json")
	paths, err := output.Write(result)
	if err != nil {
		return model.ScanResult{}, output.Paths{}, fmt.Errorf("write output: %w", err)
	}
	progress.Update("Generating graph reports", "Rendering critical / thirdparty / client exposure PNG graphs")
	graphPaths, err := report.Generate(result.BaseDir, result)
	if err != nil {
		return model.ScanResult{}, output.Paths{}, fmt.Errorf("generate graph reports: %w", err)
	}
	paths.GraphJSON = graphPaths.GraphJSON
	paths.GraphCriticalPNG = graphPaths.CriticalPNG
	paths.GraphThirdPartyPNG = graphPaths.ThirdPartyPNG
	paths.GraphExposurePNG = graphPaths.ExposurePNG

	progress.Update("Completed", fmt.Sprintf("Output saved to %s", result.BaseDir))
	return result, paths, nil
}
