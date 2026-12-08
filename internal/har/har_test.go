package har

import (
	"bytes"
	"strings"
	"testing"
)

func TestAnalyzeAggregatesRoutesWithoutCredentialFields(t *testing.T) {
	input := `{"log":{"entries":[
		{"request":{"method":"GET","url":"https://secret:password@example.com/items?token=private",
			"cookies":[{"name":"session","value":"cookie-value"}]},
			"response":{"status":200,"content":{"mimeType":"application/json","text":"response-body"}},"time":4},
		{"request":{"method":"GET","url":"https://example.com/items?token=another"},
			"response":{"status":503},"time":12},
		{"request":{"method":"GET","url":"data:text/plain,inline"}}
	]}}`
	var out bytes.Buffer
	if err := Analyze(&out, strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{`"skipped": 1`, `"requests": 2`, `"200": 1`, `"503": 1`, `"max_ms": 12`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	for _, private := range []string{"password", "token", "cookie-value", "response-body"} {
		if strings.Contains(got, private) {
			t.Errorf("output contains %q", private)
		}
	}
}
