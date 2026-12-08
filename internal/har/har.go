// Package har summarizes a saved browser capture without replaying requests.
package har

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
)

const maxCaptureBytes = 64 << 20

type entry struct {
	Request struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"request"`
	Response struct {
		Status  int `json:"status"`
		Content struct {
			MIMEType string `json:"mimeType"`
		} `json:"content"`
	} `json:"response"`
	Time float64 `json:"time"`
}

type route struct {
	Method   string         `json:"method"`
	URL      string         `json:"url"`
	Requests int            `json:"requests"`
	Statuses map[int]int    `json:"statuses"`
	Types    map[string]int `json:"content_types,omitempty"`
	MaxMS    float64        `json:"max_ms"`
}

type inventory struct {
	Requests int            `json:"requests"`
	Skipped  int            `json:"skipped"`
	Hosts    map[string]int `json:"hosts"`
	Routes   []*route       `json:"routes"`
}

// Analyze produces a JSON inventory from one HAR capture.
func Analyze(w io.Writer, r io.Reader) error {
	data, _, err := readCapture(r)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

func readCapture(r io.Reader) (inventory, json.RawMessage, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxCaptureBytes+1))
	if err != nil {
		return inventory{}, nil, err
	}
	if len(body) > maxCaptureBytes {
		return inventory{}, nil, errors.New("HAR exceeds 64 MiB")
	}
	var capture struct {
		Log struct {
			Entries []entry `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(body, &capture); err != nil {
		return inventory{}, nil, fmt.Errorf("decode HAR: %w", err)
	}
	if capture.Log.Entries == nil {
		return inventory{}, nil, errors.New("HAR is missing log.entries")
	}

	out := inventory{Requests: len(capture.Log.Entries), Hosts: make(map[string]int), Routes: []*route{}}
	type identity struct{ method, url string }
	routes := make(map[identity]*route)
	for _, event := range capture.Log.Entries {
		u, err := url.Parse(event.Request.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			out.Skipped++
			continue
		}
		u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
		key := identity{event.Request.Method, u.String()}
		item := routes[key]
		if item == nil {
			item = &route{Method: key.method, URL: key.url, Statuses: map[int]int{}, Types: map[string]int{}}
			routes[key] = item
			out.Routes = append(out.Routes, item)
		}
		item.Requests++
		item.Statuses[event.Response.Status]++
		if kind := event.Response.Content.MIMEType; kind != "" {
			item.Types[kind]++
		}
		item.MaxMS = max(item.MaxMS, event.Time)
		out.Hosts[u.Hostname()]++
	}
	sort.Slice(out.Routes, func(i, j int) bool {
		a, b := out.Routes[i], out.Routes[j]
		if a.MaxMS != b.MaxMS {
			return a.MaxMS > b.MaxMS
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.Method < b.Method
	})
	return out, body, nil
}
