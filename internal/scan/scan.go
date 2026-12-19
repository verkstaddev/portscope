package scan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options controls a scan.
type Options struct {
	Ports   []int
	Timeout time.Duration
	Workers int
}

// TLSInfo describes the certificate presented on a TLS port.
type TLSInfo struct {
	Version  string `json:"version"`
	Subject  string `json:"subject,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
	DaysLeft *int   `json:"days_left,omitempty"`
}

// Result describes one open port.
type Result struct {
	Port    int      `json:"port"`
	State   string   `json:"state"`
	Service string   `json:"service"`
	Note    string   `json:"note,omitempty"`
	Banner  string   `json:"banner,omitempty"`
	TLS     *TLSInfo `json:"tls,omitempty"`
}

// ScanResult is the complete output of one scan.
type ScanResult struct {
	Target       string   `json:"target"`
	Address      string   `json:"address"`
	PortsScanned int      `json:"ports_scanned"`
	Workers      int      `json:"workers"`
	TimeoutMS    int64    `json:"timeout_ms"`
	Open         []Result `json:"open"`
	ElapsedMS    int64    `json:"elapsed_ms"`
	PortsPerSec  float64  `json:"ports_per_sec"`
}

// Run scans every port in opts.Ports on host and returns the open ones,
// sorted by port number.
func Run(ctx context.Context, host string, opts Options) (*ScanResult, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("empty host")
	}
	if len(opts.Ports) == 0 {
		return nil, errors.New("no ports to scan")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = 100
	}
	if workers > len(opts.Ports) {
		workers = len(opts.Ports)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve host %q: %w", host, err)
	}
	address := host
	if len(addrs) > 0 {
		address = addrs[0]
	}

	started := time.Now()
	jobs := make(chan int)
	results := make(chan Result, len(opts.Ports))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if ctx.Err() != nil {
					return
				}
				if result, ok := probe(ctx, host, port, timeout); ok {
					results <- result
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, port := range opts.Ports {
			select {
			case <-ctx.Done():
				return
			case jobs <- port:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	open := make([]Result, 0)
	for result := range results {
		open = append(open, result)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })

	elapsed := time.Since(started)
	perSecond := 0.0
	if elapsed > 0 {
		perSecond = math.Round(float64(len(opts.Ports))/elapsed.Seconds()*100) / 100
	}
	return &ScanResult{
		Target:       host,
		Address:      address,
		PortsScanned: len(opts.Ports),
		Workers:      workers,
		TimeoutMS:    timeout.Milliseconds(),
		Open:         open,
		ElapsedMS:    elapsed.Milliseconds(),
		PortsPerSec:  perSecond,
	}, nil
}

func probe(ctx context.Context, host string, port int, timeout time.Duration) (Result, bool) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, false
	}
	defer conn.Close()
	service, note, banner, tlsInfo := fingerprint(addr, host, port, timeout, conn)
	return Result{
		Port:    port,
		State:   "open",
		Service: service,
		Note:    note,
		Banner:  banner,
		TLS:     tlsInfo,
	}, true
}
