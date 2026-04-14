package output

import (
	"encoding/json"
	"os"
	"path/filepath"

	"clientscan/internal/model"
)

type Paths struct {
	Inventory          string
	Metadata           string
	GraphJSON          string
	GraphCriticalPNG   string
	GraphThirdPartyPNG string
	GraphExposurePNG   string
}

func Write(result model.ScanResult) (Paths, error) {
	inventoryPath := filepath.Join(result.BaseDir, "jsinventory.json")
	metadataPath := filepath.Join(result.BaseDir, "metadata.json")

	if err := writeJSON(inventoryPath, result.Inventory); err != nil {
		return Paths{}, err
	}
	if err := writeJSON(metadataPath, result.Metadata); err != nil {
		return Paths{}, err
	}
	return Paths{Inventory: inventoryPath, Metadata: metadataPath}, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
