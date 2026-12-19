package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/auzzybuilds/portscope/internal/scan"
)

func sample() *scan.ScanResult {
	days := 67
	return &scan.ScanResult{
		Target:       "127.0.0.1",
		Address:      "127.0.0.1",
		PortsScanned: 6,
		Workers:      6,
		TimeoutMS:    500,
		Open: []scan.Result{
			{Port: 22, State: "open", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"},
			{Port: 6379, State: "open", Service: "redis", Note: "no authentication", Banner: "+PONG"},
			{
				Port:    8443,
				State:   "open",
				Service: "https",
				Banner:  "CN=demo, expires in 67 days, TLS 1.3",
				TLS:     &scan.TLSInfo{Version: "TLS 1.3", Subject: "demo", NotAfter: "2027-02-24", DaysLeft: &days},
			},
		},
		ElapsedMS:   12,
		PortsPerSec: 500,
	}
}

func TestWriteTextTable(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sample()); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"portscope 0.1.0 - 127.0.0.1 (127.0.0.1)",
		"scanned 6 ports - 6 workers - 500ms timeout",
		"PORT",
		"STATE",
		"SERVICE",
		"NOTE",
		"BANNER",
		"22/tcp",
		"ssh",
		"SSH-2.0-OpenSSH_9.6",
		"6379/tcp",
		"redis",
		"no authentication",
		"+PONG",
		"8443/tcp",
		"https",
		"CN=demo, expires in 67 days, TLS 1.3",
		"3 open - 3 closed or filtered - elapsed 12ms - 500 ports/s",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
	// Rows line up: the 22/tcp row uses "-" for an empty note.
	row := regexp.MustCompile(`(?m)^22/tcp\s+open\s+ssh\s+-\s+SSH-2\.0-OpenSSH_9\.6$`)
	if !row.MatchString(out) {
		t.Errorf("expected a dash note placeholder in output:\n%s", out)
	}
}

func TestWriteTextNoOpenPorts(t *testing.T) {
	result := sample()
	result.Open = nil
	var buf bytes.Buffer
	if err := WriteText(&buf, result); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "No open ports found.") {
		t.Fatalf("output = %q", out)
	}
	if !strings.Contains(out, "0 open - 6 closed or filtered") {
		t.Fatalf("output = %q", out)
	}
	if strings.Contains(out, "BANNER") {
		t.Fatalf("table header should not appear without open ports:\n%s", out)
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample()); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded struct {
		Target       string `json:"target"`
		Address      string `json:"address"`
		PortsScanned int    `json:"ports_scanned"`
		TimeoutMS    int64  `json:"timeout_ms"`
		Open         []struct {
			Port    int    `json:"port"`
			State   string `json:"state"`
			Service string `json:"service"`
			Note    string `json:"note"`
			TLS     *struct {
				Version  string `json:"version"`
				Subject  string `json:"subject"`
				DaysLeft int    `json:"days_left"`
			} `json:"tls"`
		} `json:"open"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Target != "127.0.0.1" || decoded.Address != "127.0.0.1" || decoded.PortsScanned != 6 || decoded.TimeoutMS != 500 {
		t.Fatalf("decoded = %+v", decoded)
	}
	if len(decoded.Open) != 3 {
		t.Fatalf("open len = %d, want 3", len(decoded.Open))
	}
	if decoded.Open[1].Service != "redis" || decoded.Open[1].Note != "no authentication" {
		t.Fatalf("open[1] = %+v", decoded.Open[1])
	}
	tlsInfo := decoded.Open[2].TLS
	if tlsInfo == nil || tlsInfo.Version != "TLS 1.3" || tlsInfo.Subject != "demo" || tlsInfo.DaysLeft != 67 {
		t.Fatalf("tls = %+v", tlsInfo)
	}
	if !strings.HasSuffix(buf.String(), "\n") {
		t.Fatal("expected a trailing newline")
	}
}
