package scan

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	maxBannerBytes = 512
	maxBannerRunes = 80
)

type hintKind int

const (
	kindServer hintKind = iota // banner-first or silent; read first, then fall back
	kindHTTP
	kindTLS
	kindRedis
	kindSilent // known port that does not talk first and needs no probe
)

var serviceNotes = map[string]string{
	"ftp":           "plaintext protocol",
	"telnet":        "plaintext protocol",
	"pop3":          "plaintext protocol",
	"imap":          "plaintext protocol",
	"mysql":         "database port exposed",
	"postgresql":    "database port exposed",
	"mongodb":       "database port exposed",
	"memcached":     "database port exposed",
	"mssql":         "database port exposed",
	"oracle":        "database port exposed",
	"elasticsearch": "data store port exposed",
	"ms-rdp":        "frequently targeted by ransomware",
	"microsoft-ds":  "frequently targeted by ransomware",
	"docker":        "Docker API - check for unauthenticated access",
	"vnc":           "remote desktop - check authentication",
}

func hintFor(port int) (service string, kind hintKind) {
	service = ServiceByPort[port]
	switch {
	case service == "":
		return "", kindServer
	case service == "https" || service == "imaps" || service == "pop3s":
		return service, kindTLS
	case service == "http" || service == "http-alt" || service == "docker" || service == "elasticsearch":
		return service, kindHTTP
	case service == "redis":
		return service, kindRedis
	case service == "ssh" || service == "ftp" || service == "smtp" || service == "telnet" ||
		service == "pop3" || service == "imap" || service == "vnc" || service == "mysql":
		return service, kindServer
	default:
		return service, kindSilent
	}
}

// fingerprint identifies the service behind an already accepted connection.
// conn is used for banner-first protocols; other probes open their own
// short-lived connections to addr so a failed probe cannot poison the next one.
func fingerprint(addr, host string, port int, timeout time.Duration, conn net.Conn) (service, note, banner string, tlsInfo *TLSInfo) {
	hint, kind := hintFor(port)
	switch kind {
	case kindTLS:
		if info, ok := probeTLS(addr, host, timeout); ok {
			if hint == "" {
				hint = "tls"
			}
			return hint, tlsNote(info), tlsBanner(info), info
		}
		if hint == "https" {
			if code, server, ok := probeHTTP(addr, host, timeout); ok {
				return "http", "", httpBanner(code, server), nil
			}
		}
		return hint, serviceNotes[hint], "", nil

	case kindHTTP:
		if code, server, ok := probeHTTP(addr, host, timeout); ok {
			svc := "http"
			switch hint {
			case "docker", "elasticsearch":
				svc = hint
			}
			return svc, serviceNotes[hint], httpBanner(code, server), nil
		}
		return hint, serviceNotes[hint], "", nil

	case kindRedis:
		if reply, ok := probeRedis(addr, timeout); ok {
			first := firstLine(reply)
			switch {
			case strings.HasPrefix(first, "+PONG"):
				return "redis", "no authentication", first, nil
			case strings.Contains(strings.ToUpper(first), "NOAUTH"):
				return "redis", "authentication required", first, nil
			default:
				return "redis", "", first, nil
			}
		}
		return "redis", "", "", nil

	case kindSilent:
		return hint, serviceNotes[hint], "", nil

	default: // kindServer
		if raw, ok := readServerFirst(conn, firstByteWait(timeout)); ok {
			if svc, svcNote, svcBanner, matched := parseServerBanner(raw, hint); matched {
				return svc, svcNote, svcBanner, nil
			}
			if hint != "" {
				return hint, serviceNotes[hint], snippet(raw), nil
			}
			return "unknown", "", snippet(raw), nil
		}
		if hint != "" {
			return hint, serviceNotes[hint], "", nil
		}
		// Unknown port with no banner: try TLS first (an HTTPS server answers a
		// plain HTTP probe with a misleading 400), then a plain HTTP request.
		if info, ok := probeTLS(addr, host, timeout); ok {
			return "tls", tlsNote(info), tlsBanner(info), info
		}
		if code, server, ok := probeHTTP(addr, host, timeout); ok {
			return "http", "", httpBanner(code, server), nil
		}
		return "unknown", "", "", nil
	}
}

func firstByteWait(timeout time.Duration) time.Duration {
	if timeout > 250*time.Millisecond {
		return 250 * time.Millisecond
	}
	return timeout
}

func readServerFirst(conn net.Conn, wait time.Duration) ([]byte, bool) {
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, false
	}
	buf := make([]byte, maxBannerBytes)
	n, _ := conn.Read(buf)
	if n > 0 {
		return append([]byte(nil), buf[:n]...), true
	}
	return nil, false
}

// parseServerBanner recognises services that send data before the client speaks.
func parseServerBanner(raw []byte, hint string) (service, note, banner string, matched bool) {
	trimmed := strings.TrimSpace(string(raw))
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(trimmed, "SSH-"):
		return "ssh", "", snippet(raw), true
	case strings.HasPrefix(trimmed, "220"):
		switch {
		case strings.Contains(lower, "ftp"):
			return "ftp", serviceNotes["ftp"], snippet(raw), true
		case strings.Contains(lower, "smtp"), strings.Contains(lower, "esmtp"), strings.Contains(lower, "mail"):
			return "smtp", "", snippet(raw), true
		case hint == "smtp" || hint == "ftp":
			return hint, serviceNotes[hint], snippet(raw), true
		default:
			return "", "", "", false
		}
	case strings.HasPrefix(trimmed, "+OK"):
		if hint == "pop3" {
			return "pop3", serviceNotes["pop3"], snippet(raw), true
		}
		return "", "", "", false
	case strings.HasPrefix(trimmed, "* OK"):
		if hint == "imap" {
			return "imap", serviceNotes["imap"], snippet(raw), true
		}
		return "", "", "", false
	case strings.HasPrefix(trimmed, "RFB "):
		return "vnc", serviceNotes["vnc"], snippet(raw), true
	case len(raw) >= 5 && raw[3] == 0 && raw[4] == 10:
		// MySQL wire protocol: 3-byte length, sequence id 0, protocol version 10.
		return "mysql", serviceNotes["mysql"], "MySQL handshake", true
	default:
		return "", "", "", false
	}
}

func probeHTTP(addr, host string, timeout time.Duration) (code int, server string, ok bool) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return 0, "", false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, "", false
	}
	request := "HEAD / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: portscope\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		return 0, "", false
	}
	reader := bufio.NewReaderSize(conn, 4096)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/") {
		return 0, "", false
	}
	fields := strings.Fields(status)
	if len(fields) < 2 {
		return 0, "", false
	}
	code, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, "", false
	}
	for {
		line, readErr := reader.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "server:") {
			server = strings.TrimSpace(trimmed[len("server:"):])
		}
		if readErr != nil {
			break
		}
	}
	return code, server, true
}

func probeRedis(addr string, timeout time.Duration) (string, bool) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", false
	}
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "", false
	}
	buf := make([]byte, maxBannerBytes)
	n, _ := conn.Read(buf)
	if n == 0 {
		return "", false
	}
	return string(buf[:n]), true
}

func probeTLS(addr, host string, timeout time.Duration) (*TLSInfo, bool) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // inspection only; portscope reports the certificate, it does not trust it
		ServerName:         host,
	})
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	state := conn.ConnectionState()
	info := &TLSInfo{Version: tls.VersionName(state.Version)}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.Subject = cert.Subject.CommonName
		if info.Subject == "" {
			info.Subject = cert.Subject.String()
		}
		info.Issuer = cert.Issuer.CommonName
		info.NotAfter = cert.NotAfter.UTC().Format("2006-01-02")
		days := int(time.Until(cert.NotAfter).Hours() / 24)
		info.DaysLeft = &days
	}
	return info, true
}

func tlsNote(info *TLSInfo) string {
	if info == nil || info.DaysLeft == nil {
		return ""
	}
	days := *info.DaysLeft
	if days < 0 {
		return "certificate expired"
	}
	if days < 30 {
		return fmt.Sprintf("certificate expires in %d days", days)
	}
	return ""
}

func tlsBanner(info *TLSInfo) string {
	if info == nil {
		return ""
	}
	parts := make([]string, 0, 3)
	if info.Subject != "" {
		parts = append(parts, "CN="+info.Subject)
	}
	if info.DaysLeft != nil {
		parts = append(parts, fmt.Sprintf("expires in %d days", *info.DaysLeft))
	}
	if info.Version != "" {
		parts = append(parts, info.Version)
	}
	return strings.Join(parts, ", ")
}

func httpBanner(code int, server string) string {
	if server != "" {
		return fmt.Sprintf("%s (HTTP %d)", server, code)
	}
	return fmt.Sprintf("HTTP %d", code)
}

func firstLine(text string) string {
	text = strings.TrimSpace(text)
	if idx := strings.IndexAny(text, "\r\n"); idx >= 0 {
		text = text[:idx]
	}
	return trimRunes(text, maxBannerRunes)
}

func snippet(raw []byte) string {
	text := strings.TrimSpace(string(raw))
	if idx := strings.IndexAny(text, "\r\n"); idx >= 0 {
		text = strings.TrimSpace(text[:idx])
	}
	text = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	return trimRunes(text, maxBannerRunes)
}

func trimRunes(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit-3]) + "..."
}
