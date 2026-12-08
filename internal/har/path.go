package har

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type captureReport struct {
	File    string          `json:"file"`
	Summary *inventory      `json:"summary,omitempty"`
	Session json.RawMessage `json:"session,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// AnalyzePath accepts a capture or a directory tree of .har files. In details
// mode it preserves session fields exactly as exported, including extensions.
func AnalyzePath(w io.Writer, path string, details bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return errors.New("expected a regular HAR file or directory")
		}
		result := analyzeFile(path, filepath.Base(path), details)
		if result.Error != "" {
			return errors.New(result.Error)
		}
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		if !details {
			return encoder.Encode(result.Summary)
		}
		return encoder.Encode(result)
	}

	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	var files []string
	if err := filepath.WalkDir(path, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() && strings.EqualFold(filepath.Ext(name), ".har") {
			files = append(files, name)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("directory contains no .har files")
	}

	if _, err := fmt.Fprint(w, "[\n"); err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	failures := 0
	for i, name := range files {
		if i > 0 {
			if _, err := fmt.Fprint(w, ",\n"); err != nil {
				return err
			}
		}
		relative, err := filepath.Rel(path, name)
		if err != nil {
			return err
		}
		result := analyzeFile(name, relative, details)
		if result.Error != "" {
			failures++
		}
		if err := encoder.Encode(result); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w, "]"); err != nil {
		return err
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d HAR files failed; see the report for details", failures, len(files))
	}
	return nil
}

func analyzeFile(path, label string, details bool) captureReport {
	result := captureReport{File: label}
	file, err := os.Open(path)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer file.Close()

	summary, session, err := readCapture(file)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Summary = &summary
	if details {
		result.Session = session
	}
	return result
}
