package report

import (
	"os"
	"path/filepath"
	"time"

	"github.com/projectakshith/netsniff/internal/engine"
)

// Save writes a private JSON report to the user's netsniff scan directory.
func Save(res *engine.Result) (string, error) {
	dir, err := scanDir()
	if err != nil {
		return "", err
	}
	return save(dir, res)
}

func scanDir() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "netsniff", "scans"), nil
}

func save(dir string, res *engine.Result) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, time.Now().UTC().Format("20060102T150405Z")+"-*.tmp")
	if err != nil {
		return "", err
	}
	name := file.Name()
	defer os.Remove(name)
	if err := JSON(file, res); err != nil {
		file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	destination := name[:len(name)-len(".tmp")] + ".json"
	if err := os.Rename(name, destination); err != nil {
		return "", err
	}
	return destination, nil
}
