package scan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func startTCP(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				handle(c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split host port %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port %q: %v", portText, err)
	}
	return port
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestParsePortsTop(t *testing.T) {
	ports, err := ParsePorts("top")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	if len(ports) != len(DefaultPorts) {
		t.Fatalf("len = %d, want %d", len(ports), len(DefaultPorts))
	}
	if len(ports) != 33 {
		t.Fatalf("expected 33 default ports, got %d", len(ports))
	}
	for i := 1; i < len(ports); i++ {
		if ports[i] <= ports[i-1] {
			t.Fatalf("ports are not sorted and unique at index %d: %v", i, ports)
		}
	}
	for _, port := range ports {
		if _, ok := ServiceByPort[port]; !ok {
			t.Errorf("default port %d has no service name", port)
		}
	}
}

func TestParsePortsMix(t *testing.T) {
	ports, err := ParsePorts("443, 80, 8000-8002,80")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("got %v, want %v", ports, want)
	}
}

func TestParsePortsFullRange(t *testing.T) {
	ports, err := ParsePorts("1-65535")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	if len(ports) != 65535 || ports[0] != 1 || ports[len(ports)-1] != 65535 {
		t.Fatalf("unexpected range result: len=%d", len(ports))
	}
}

func TestParsePortsInvalid(t *testing.T) {
	for _, spec := range []string{"", "abc", "0", "65536", "100-50", "80-", "-80", "80,,443", ",", "1-65536", "20-10"} {
		if _, err := ParsePorts(spec); err == nil {
			t.Errorf("ParsePorts(%q) expected an error", spec)
		}
	}
}

func TestRunFindsOpenPortAndSSHBanner(t *testing.T) {
	addr := startTCP(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
	})
	openPort := portOf(t, addr)
	closedPort := freePort(t)

	result, err := Run(context.Background(), "127.0.0.1", Options{
		Ports:   []int{closedPort, openPort},
		Timeout: 500 * time.Millisecond,
		Workers: 10,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Open) != 1 {
		t.Fatalf("expected 1 open port, got %+v", result.Open)
	}
	got := result.Open[0]
	if got.Port != openPort {
		t.Errorf("port = %d, want %d", got.Port, openPort)
	}
	if got.State != "open" || got.Service != "ssh" {
		t.Errorf("state/service = %q/%q, want open/ssh", got.State, got.Service)
	}
	if !strings.Contains(got.Banner, "OpenSSH_9.6p1") {
		t.Errorf("banner = %q", got.Banner)
	}
	if got.TLS != nil {
		t.Errorf("TLS info should be nil for SSH, got %+v", got.TLS)
	}
	if result.Target != "127.0.0.1" || result.Address != "127.0.0.1" {
		t.Errorf("target/address = %q/%q", result.Target, result.Address)
	}
	if result.PortsScanned != 2 {
		t.Errorf("ports scanned = %d, want 2", result.PortsScanned)
	}
	if result.Workers != 2 {
		t.Errorf("workers = %d, want 2 (clamped to port count)", result.Workers)
	}
	if result.TimeoutMS != 500 {
		t.Errorf("timeout ms = %d, want 500", result.TimeoutMS)
	}
	if result.ElapsedMS < 0 || result.PortsPerSec <= 0 {
		t.Errorf("elapsed=%d ports/s=%v", result.ElapsedMS, result.PortsPerSec)
	}
}

func TestRunReturnsOpenPortsSorted(t *testing.T) {
	first := startTCP(t, func(conn net.Conn) { _, _ = conn.Write([]byte("SSH-2.0-One\r\n")) })
	second := startTCP(t, func(conn net.Conn) { _, _ = conn.Write([]byte("SSH-2.0-Two\r\n")) })
	p1, p2 := portOf(t, first), portOf(t, second)
	if p1 > p2 {
		p1, p2 = p2, p1
	}
	result, err := Run(context.Background(), "127.0.0.1", Options{
		Ports:   []int{p2, p1},
		Timeout: 500 * time.Millisecond,
		Workers: 2,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Open) != 2 {
		t.Fatalf("expected 2 open ports, got %d", len(result.Open))
	}
	if result.Open[0].Port != p1 || result.Open[1].Port != p2 {
		t.Fatalf("ports not sorted: %d, %d", result.Open[0].Port, result.Open[1].Port)
	}
}

func TestRunValidation(t *testing.T) {
	if _, err := Run(context.Background(), "  ", Options{Ports: []int{80}}); err == nil {
		t.Error("expected an error for an empty host")
	}
	if _, err := Run(context.Background(), "127.0.0.1", Options{}); err == nil {
		t.Error("expected an error for an empty port list")
	}
}

func TestRunCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, "127.0.0.1", Options{Ports: []int{80}, Timeout: 100 * time.Millisecond}); err == nil {
		t.Error("expected an error for a cancelled context")
	}
}

func TestFingerprintHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "demo-nginx/1.24.0")
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")
	conn := dial(t, addr)
	service, note, banner, tlsInfo := fingerprint(addr, "127.0.0.1", 8080, 500*time.Millisecond, conn)
	if service != "http" || note != "" || tlsInfo != nil {
		t.Fatalf("service=%q note=%q tls=%v", service, note, tlsInfo)
	}
	if banner != "demo-nginx/1.24.0 (HTTP 201)" {
		t.Fatalf("banner = %q", banner)
	}
}

func TestFingerprintHTTPWithoutServerHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")
	conn := dial(t, addr)
	service, _, banner, _ := fingerprint(addr, "127.0.0.1", 80, 500*time.Millisecond, conn)
	if service != "http" || banner != "HTTP 204" {
		t.Fatalf("service=%q banner=%q", service, banner)
	}
}

func TestFingerprintRedisNoAuth(t *testing.T) {
	addr := startTCP(t, func(conn net.Conn) {
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil || !strings.Contains(string(buf[:n]), "PING") {
			return
		}
		_, _ = conn.Write([]byte("+PONG\r\n"))
	})
	conn := dial(t, addr)
	service, note, banner, tlsInfo := fingerprint(addr, "127.0.0.1", 6379, 500*time.Millisecond, conn)
	if service != "redis" {
		t.Fatalf("service = %q, want redis", service)
	}
	if note != "no authentication" {
		t.Fatalf("note = %q, want 'no authentication'", note)
	}
	if banner != "+PONG" {
		t.Fatalf("banner = %q, want +PONG", banner)
	}
	if tlsInfo != nil {
		t.Fatalf("unexpected TLS info: %+v", tlsInfo)
	}
}

func TestFingerprintRedisWithAuth(t *testing.T) {
	addr := startTCP(t, func(conn net.Conn) {
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("-NOAUTH Authentication required.\r\n"))
	})
	conn := dial(t, addr)
	service, note, banner, _ := fingerprint(addr, "127.0.0.1", 6379, 500*time.Millisecond, conn)
	if service != "redis" || note != "authentication required" {
		t.Fatalf("service=%q note=%q", service, note)
	}
	if !strings.HasPrefix(banner, "-NOAUTH") {
		t.Fatalf("banner = %q", banner)
	}
}

func TestFingerprintTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "https://")
	conn := dial(t, addr)
	service, _, banner, tlsInfo := fingerprint(addr, "127.0.0.1", 443, time.Second, conn)
	if service != "https" {
		t.Fatalf("service = %q, want https", service)
	}
	if tlsInfo == nil {
		t.Fatal("expected TLS info")
	}
	if !strings.HasPrefix(tlsInfo.Version, "TLS") {
		t.Fatalf("version = %q", tlsInfo.Version)
	}
	if tlsInfo.NotAfter == "" || tlsInfo.DaysLeft == nil {
		t.Fatalf("missing certificate details: %+v", tlsInfo)
	}
	if !strings.Contains(banner, "TLS") {
		t.Fatalf("banner = %q", banner)
	}
}

func TestFingerprintUnknownPortDetectsTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "https://")
	conn := dial(t, addr)
	service, _, banner, tlsInfo := fingerprint(addr, "127.0.0.1", 12345, 500*time.Millisecond, conn)
	if service != "tls" || tlsInfo == nil {
		t.Fatalf("service=%q tls=%v banner=%q", service, tlsInfo, banner)
	}
}

func TestFingerprintMySQLHandshake(t *testing.T) {
	greeting := []byte{0x4a, 0x00, 0x00, 0x00, 0x0a, '8', '.', '0', '.', '3', '6', 0x00}
	addr := startTCP(t, func(conn net.Conn) {
		_, _ = conn.Write(greeting)
	})
	conn := dial(t, addr)
	service, note, banner, _ := fingerprint(addr, "127.0.0.1", 3306, 500*time.Millisecond, conn)
	if service != "mysql" || note != "database port exposed" || banner != "MySQL handshake" {
		t.Fatalf("service=%q note=%q banner=%q", service, note, banner)
	}
}

func TestFingerprintSilentHintFallsBackToServiceName(t *testing.T) {
	addr := startTCP(t, func(conn net.Conn) {
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
	})
	conn := dial(t, addr)
	service, note, banner, tlsInfo := fingerprint(addr, "127.0.0.1", 5432, 200*time.Millisecond, conn)
	if service != "postgresql" || note != "database port exposed" || banner != "" || tlsInfo != nil {
		t.Fatalf("service=%q note=%q banner=%q tls=%v", service, note, banner, tlsInfo)
	}
}

func TestParseServerBanner(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		hint    string
		service string
		matched bool
	}{
		{"ssh", "SSH-2.0-OpenSSH_9.6p1\r\n", "", "ssh", true},
		{"ftp", "220 (vsFTPd 3.0.5)\r\n", "ftp", "ftp", true},
		{"smtp", "220 mail.example.com ESMTP Postfix\r\n", "smtp", "smtp", true},
		{"pop3", "+OK Dovecot ready.\r\n", "pop3", "pop3", true},
		{"imap", "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "imap", "imap", true},
		{"vnc", "RFB 003.008\n", "", "vnc", true},
		{"generic 220 on ftp port", "220 Service ready\r\n", "ftp", "ftp", true},
		{"generic 220 on unknown port", "220 Service ready\r\n", "", "", false},
		{"pop3 greeting on wrong port", "+OK ready\r\n", "ftp", "", false},
		{"random text", "hello there\r\n", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service, _, banner, matched := parseServerBanner([]byte(tc.raw), tc.hint)
			if matched != tc.matched {
				t.Fatalf("matched = %v, want %v", matched, tc.matched)
			}
			if service != tc.service {
				t.Fatalf("service = %q, want %q", service, tc.service)
			}
			if matched && banner == "" {
				t.Fatal("expected a banner for a matched service")
			}
		})
	}
}

func TestTLSHelpers(t *testing.T) {
	days := 5
	info := &TLSInfo{Version: "TLS 1.3", Subject: "example.com", DaysLeft: &days}
	if note := tlsNote(info); note != "certificate expires in 5 days" {
		t.Fatalf("note = %q", note)
	}
	banner := tlsBanner(info)
	if !strings.Contains(banner, "CN=example.com") || !strings.Contains(banner, "TLS 1.3") {
		t.Fatalf("banner = %q", banner)
	}
	expired := -1
	if note := tlsNote(&TLSInfo{DaysLeft: &expired}); note != "certificate expired" {
		t.Fatalf("expired note = %q", note)
	}
	if note := tlsNote(nil); note != "" {
		t.Fatalf("nil note = %q", note)
	}
	if tlsNote(&TLSInfo{}) != "" {
		t.Fatal("expected empty note without days_left")
	}
}

func TestSnippetAndFirstLine(t *testing.T) {
	if got := snippet([]byte("  SSH-2.0-OpenSSH_9.6\r\nsecond line  ")); got != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("snippet = %q", got)
	}
	long := strings.Repeat("a", 120)
	got := snippet([]byte(long))
	if len(got) != 80 || !strings.HasSuffix(got, "...") {
		t.Fatalf("len=%d got=%q", len(got), got)
	}
	if firstLine("\r\n+PONG\r\n") != "+PONG" {
		t.Fatalf("firstLine = %q", firstLine("\r\n+PONG\r\n"))
	}
}
