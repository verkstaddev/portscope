// Package scan implements TCP connect scanning and light service fingerprinting.
package scan

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ServiceByPort maps well-known default ports to service names.
var ServiceByPort = map[int]string{
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "domain",
	80:    "http",
	110:   "pop3",
	111:   "rpcbind",
	135:   "msrpc",
	139:   "netbios-ssn",
	143:   "imap",
	443:   "https",
	445:   "microsoft-ds",
	993:   "imaps",
	995:   "pop3s",
	1433:  "mssql",
	1521:  "oracle",
	2049:  "nfs",
	2375:  "docker",
	3000:  "http-alt",
	3306:  "mysql",
	3389:  "ms-rdp",
	5000:  "http-alt",
	5432:  "postgresql",
	5900:  "vnc",
	6379:  "redis",
	8000:  "http-alt",
	8080:  "http-alt",
	8443:  "https",
	9000:  "http-alt",
	9200:  "elasticsearch",
	11211: "memcached",
	27017: "mongodb",
}

// DefaultPorts is the list of common ports scanned when the user passes "top".
var DefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
	1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379,
	8000, 8080, 8443, 9000, 9200, 11211, 27017,
}

// ParsePorts turns "top", "80,443", "8000-8010" or a mix into a sorted,
// duplicate-free list of ports.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if strings.EqualFold(spec, "top") {
		return append([]int(nil), DefaultPorts...), nil
	}
	seen := make(map[int]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty port entry in %q", spec)
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, errStart := parsePort(bounds[0])
			end, errEnd := parsePort(bounds[1])
			if errStart != nil || errEnd != nil {
				return nil, fmt.Errorf("invalid port range %q: use START-END with ports 1-65535", part)
			}
			if start > end {
				return nil, fmt.Errorf("port range %q is reversed", part)
			}
			for port := start; port <= end; port++ {
				seen[port] = true
			}
			continue
		}
		port, err := parsePort(part)
		if err != nil {
			return nil, err
		}
		seen[port] = true
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("no ports to scan in %q", spec)
	}
	out := make([]int, 0, len(seen))
	for port := range seen {
		out = append(out, port)
	}
	sort.Ints(out)
	return out, nil
}

func parsePort(text string) (int, error) {
	text = strings.TrimSpace(text)
	port, err := strconv.Atoi(text)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q: must be a number from 1 to 65535", text)
	}
	return port, nil
}
