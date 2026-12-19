package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRunVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if strings.TrimSpace(out.String()) != "portscope 0.1.0" {
		t.Fatalf("out = %q", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestRunHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	for _, want := range []string{"portscope scan <host>", "--ports", "written permission"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help output missing %q:\n%s", want, out.String())
		}
	}
}

func TestRunUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"nope"},
		{"scan"},
		{"scan", "127.0.0.1", "extra"},
		{"scan", "127.0.0.1", "--ports", "abc"},
		{"scan", "127.0.0.1", "--ports", "100-50"},
		{"scan", "127.0.0.1", "--workers", "0"},
		{"scan", "127.0.0.1", "--workers", "5000"},
		{"scan", "127.0.0.1", "--timeout", "0s"},
		{"scan", "127.0.0.1", "--bogus"},
	}
	for _, args := range cases {
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut)
		if code != 2 {
			t.Errorf("run(%v) = %d, want 2 (stderr: %s)", args, code, errOut.String())
		}
		if errOut.Len() == 0 {
			t.Errorf("run(%v) wrote nothing to stderr", args)
		}
	}
}

func TestRunScanHelpExitsZero(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "Usage: portscope scan <host>") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestRunScanJSONAgainstLocalSSHListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"))
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var out, errOut bytes.Buffer
	code := run(
		[]string{"scan", "127.0.0.1", "--ports", strconv.Itoa(port), "--json", "--timeout", "1s", "--workers", "4"},
		&out, &errOut,
	)
	if code != 0 {
		t.Fatalf("code = %d, stderr: %s", code, errOut.String())
	}
	var decoded struct {
		Target       string `json:"target"`
		PortsScanned int    `json:"ports_scanned"`
		TimeoutMS    int64  `json:"timeout_ms"`
		Open         []struct {
			Port    int    `json:"port"`
			State   string `json:"state"`
			Service string `json:"service"`
			Banner  string `json:"banner"`
		} `json:"open"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if decoded.Target != "127.0.0.1" || decoded.PortsScanned != 1 || decoded.TimeoutMS != 1000 {
		t.Fatalf("decoded = %+v", decoded)
	}
	if len(decoded.Open) != 1 {
		t.Fatalf("open = %+v", decoded.Open)
	}
	got := decoded.Open[0]
	if got.Port != port || got.State != "open" || got.Service != "ssh" {
		t.Fatalf("open[0] = %+v", got)
	}
	if !strings.Contains(got.Banner, "OpenSSH") {
		t.Fatalf("banner = %q", got.Banner)
	}
}

func TestRunScanTextOutput(t *testing.T) {
	port := closedPort(t)
	var out, errOut bytes.Buffer
	code := run([]string{"scan", "127.0.0.1", "--ports", strconv.Itoa(port), "--timeout", "200ms"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d, stderr: %s", code, errOut.String())
	}
	for _, want := range []string{
		"portscope 0.1.0 - 127.0.0.1 (127.0.0.1)",
		"scanned 1 ports",
		"No open ports found.",
		"ports/s",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout missing %q:\n%s", want, out.String())
		}
	}
}

func TestRunScanWritesOutFile(t *testing.T) {
	port := closedPort(t)
	target := filepath.Join(t.TempDir(), "report.txt")
	var out, errOut bytes.Buffer
	code := run(
		[]string{"scan", "127.0.0.1", "--ports", strconv.Itoa(port), "--timeout", "200ms", "--out", target},
		&out, &errOut,
	)
	if code != 0 {
		t.Fatalf("code = %d, stderr: %s", code, errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should be empty when --out is set, got %q", out.String())
	}
	if !strings.Contains(errOut.String(), "wrote report to") {
		t.Fatalf("stderr = %q", errOut.String())
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !strings.Contains(string(content), "No open ports found.") {
		t.Fatalf("report = %q", string(content))
	}
}

func TestRunScanUnwritableOutFile(t *testing.T) {
	port := closedPort(t)
	var out, errOut bytes.Buffer
	code := run(
		[]string{"scan", "127.0.0.1", "--ports", strconv.Itoa(port), "--timeout", "200ms", "--out", filepath.Join(t.TempDir(), "missing", "report.txt")},
		&out, &errOut,
	)
	if code != 2 {
		t.Fatalf("code = %d, want 2 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "cannot write") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}
