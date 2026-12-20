# portscope

[![CI](https://github.com/verkstaddev/portscope/actions/workflows/ci.yml/badge.svg)](https://github.com/verkstaddev/portscope/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

**portscope is a concurrent TCP port scanner and service fingerprinter in Go.** It scans ports with a worker pool, grabs banners, speaks just enough of a few protocols to classify what is listening (SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL, HTTP, TLS, Redis), inspects TLS certificates and flags risky exposures. Standard library only.

```text
$ bash scripts/demo.sh
portscope 0.1.0 - 127.0.0.1 (127.0.0.1)
scanned 7 ports - 7 workers - 500ms timeout

PORT      STATE  SERVICE  NOTE               BANNER
2222/tcp  open   ssh      -                  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
6379/tcp  open   redis    no authentication  +PONG
8080/tcp  open   http     -                  demo-nginx/1.24.0 (HTTP 200)

3 open - 4 closed or filtered - elapsed 1ms - 6484 ports/s
```

## Why it exists

`nmap` is the right tool for deep reconnaissance. portscope covers the everyday developer and defender question: which ports are open on this host, what is behind them, and does anything look risky? Output is compact, script-friendly and easy to read.

## Quick start

Requires Go 1.23 or newer. No third-party modules.

```bash
go build -o bin/portscope ./cmd/portscope

./bin/portscope scan 127.0.0.1                          # 33 common ports
./bin/portscope scan 127.0.0.1 --ports 22,80,8000-8010 --timeout 300ms --workers 50
./bin/portscope scan 127.0.0.1 --json --out scan.json
bash scripts/demo.sh                                    # fake local SSH, HTTP and Redis + a scan
```

## What it does

| Stage | Behaviour |
| --- | --- |
| Port spec | `top` (33 common ports), lists (`22,80,443`), ranges (`8000-8010`), mixed; de-duplicated and sorted |
| Connect scan | worker pool (default 100), dial timeout per port (default 500 ms); open ports are reported, everything else counts as closed or filtered |
| Service hint | port table maps 33 ports to expected services (ftp, ssh, http, https, mysql, redis, ...) |
| Banner / protocol probes | see the table below |
| Risk notes | plaintext protocols, exposed data stores, ransomware-favoured services, unauthenticated Redis, Docker hint |
| Output | aligned text table or JSON (`--json`), optional `--out FILE` |

Probing strategy:

| Port type | Probe |
| --- | --- |
| TLS (`443`, `8443`, `993`, `995`) | TLS handshake (inspection only, no verification): protocol version, certificate CN, issuer, expiry date, days left |
| HTTP (`80`, `3000`, `5000`, `8000`, `8080`, `9000`, `2375`, `9200`) | `HEAD /` request: status code and `Server` header |
| Redis (`6379`) | `PING`: `+PONG` means no authentication, `-NOAUTH` means authentication is required |
| Banner-first (`22`, `21`, `25`, `110`, `143`, `5900`, `23`, `3306`) | read what the server sends first: SSH, FTP, SMTP, POP3, IMAP and VNC banners, MySQL handshake |
| Silent known ports | report the default service name and its risk note |
| Any other port | read a banner if one arrives, then try TLS, then plain HTTP, else `unknown` |

## Usage reference

| Flag | Default | Notes |
| --- | --- | --- |
| `--ports` | `top` | `top`, `80,443`, `8000-8010` or a mix |
| `--timeout` | `500ms` | connect timeout per port (Go duration syntax) |
| `--workers` | `100` | concurrent workers, 1-1000 (clamped to the number of ports) |
| `--json` | off | JSON output instead of the text table |
| `--out FILE` | stdout | write the report to a file |

Exit codes: `0` scan finished, `1` runtime error (for example a DNS failure), `2` usage error or unwritable output, `130` interrupted (Ctrl+C).

Only scan systems you own or have written permission to test.

## Measured results

| Run | Result |
| --- | --- |
| Demo scan (`bash scripts/demo.sh`, 7 ports, 3 fake local services) | 3 open (ssh, redis, http), Redis flagged `no authentication`, 1 ms elapsed |
| Localhost `1-1024`, 200 ms timeout, 100 workers (three consecutive runs) | 1024 ports in 19 ms, 19 ms, 19 ms -> 53,159 / 51,798 / 51,906 ports/s; 0 open ports |
| Test suite | 30 test functions (plus 10 table subtests) pass under `go test -race ./...`; `go vet` and `gofmt` clean |

The localhost numbers come from a single Linux VM and closed ports (immediate refusals). They say little about scans across a real network, where timeouts dominate.

## Testing

```bash
go vet ./...
go test -race ./...
```

Tests cover port-spec parsing, open and closed detection, banner parsing (SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL), HTTP and Redis probes, TLS inspection, unknown-port detection, CLI flags, exit codes and output renderers. The scanner and tests only connect to listeners they start on `127.0.0.1`.

## Limitations

- Connect scan only: a non-open port is reported as "closed or filtered"; the scanner cannot tell which.
- No SYN scan, OS detection or UDP. It opens normal TCP connections.
- Fingerprinting is heuristic: banners and first replies can be spoofed or missing.
- TLS inspection skips certificate verification on purpose; it reports what the server presents.
- Probes send only `HEAD /`, `PING` and a TLS handshake. No exploitation or authentication attempts.
- On unknown ports, HTTP and TLS probes run after a short banner wait (up to 250 ms).

## Project layout

```text
portscope/
  cmd/portscope/          main.go, main_test.go (CLI and flags)
  internal/scan/          ports.go, scan.go, banner.go, scan_test.go
  internal/report/        report.go, report_test.go (text and JSON)
  scripts/demo.sh         local fake SSH, HTTP and Redis services + scan
  .github/workflows/ci.yml
```

## License

MIT - see [LICENSE](LICENSE).
