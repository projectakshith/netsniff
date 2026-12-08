package report

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/projectakshith/netsniff/internal/engine"
)

// Run stores one scan and any raw observations together.
type Run struct {
	dir string
}

func NewRun(root, hostname string) (*Run, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	host := strings.Map(func(ch rune) rune {
		if ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' {
			return ch
		}
		return '_'
	}, strings.ToLower(hostname))
	host = strings.Trim(host, ".")
	if host == "" {
		host = "target"
	}
	parent := filepath.Join(root, host)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, time.Now().UTC().Format("20060102T150405Z")+"-*")
	if err != nil {
		return nil, err
	}
	return &Run{dir: dir}, nil
}

func (r *Run) Save(res *engine.Result) (string, error) {
	return save(r.dir, res)
}

func save(dir string, res *engine.Result) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, "report-*.tmp")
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
	destination := filepath.Join(dir, "report.json")
	if err := os.Rename(name, destination); err != nil {
		return "", err
	}
	return destination, nil
}
