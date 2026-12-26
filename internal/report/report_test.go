package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/sshdvet/internal/analyzer"
)

func TestReportFormats(t *testing.T) {
	res := analyzer.AnalyzeContent("sshd_config", "PermitRootLogin yes\nPasswordAuthentication yes\n", analyzer.Options{})

	var tableBuf bytes.Buffer
	if err := WriteTable(&tableBuf, res); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	if !strings.Contains(tableBuf.String(), "SSH001") || !strings.Contains(tableBuf.String(), "hardening score") {
		t.Fatalf("unexpected table output:\n%s", tableBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, res); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed.Summary.Total == 0 {
		t.Fatalf("expected findings in JSON")
	}

	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, res, "0.1.0"); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}
