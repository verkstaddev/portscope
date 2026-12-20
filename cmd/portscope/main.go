// Command portscope scans TCP ports on hosts you own or are authorized to test.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/verkstaddev/portscope/internal/report"
	"github.com/verkstaddev/portscope/internal/scan"
)

const version = "0.1.0"

const usage = `portscope - TCP port scanner and service fingerprinter

Usage:
  portscope scan <host> [flags]
  portscope version

Scan flags:
  --ports string     "top" (33 common ports), "80,443" or "8000-8010" (default "top")
  --timeout duration connect timeout per port (default 500ms)
  --workers int      concurrent workers (default 100)
  --json             write JSON instead of a text table
  --out string       write the report to a file instead of standard output

Only scan systems you own or have written permission to test.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "portscope %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "portscope: unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, usage)
		return 2
	}
}

// splitArgs separates flags from positional arguments so that flags may appear
// before or after the host (Go's flag package stops at the first positional).
func splitArgs(args []string) (flagArgs, positionals []string) {
	valueFlags := map[string]bool{"ports": true, "timeout": true, "workers": true, "out": true}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if len(arg) > 1 && strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return flagArgs, positionals
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	portsFlag := fs.String("ports", "top", `ports to scan: "top", "80,443" or "8000-8010"`)
	timeoutFlag := fs.Duration("timeout", 500*time.Millisecond, "connect timeout per port")
	workersFlag := fs.Int("workers", 100, "number of concurrent workers")
	jsonFlag := fs.Bool("json", false, "write JSON output")
	outFlag := fs.String("out", "", "write the report to a file instead of standard output")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: portscope scan <host> [flags]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintln(stderr, "\nOnly scan systems you own or have written permission to test.")
	}

	flagArgs, positionals := splitArgs(args)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(positionals) != 1 {
		fmt.Fprintln(stderr, "portscope: scan needs exactly one host, for example: portscope scan 127.0.0.1")
		return 2
	}
	host := positionals[0]
	ports, err := scan.ParsePorts(*portsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "portscope: %v\n", err)
		return 2
	}
	if *workersFlag < 1 || *workersFlag > 1000 {
		fmt.Fprintln(stderr, "portscope: --workers must be between 1 and 1000")
		return 2
	}
	if *timeoutFlag <= 0 {
		fmt.Fprintln(stderr, "portscope: --timeout must be greater than 0")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	result, err := scan.Run(ctx, host, scan.Options{
		Ports:   ports,
		Timeout: *timeoutFlag,
		Workers: *workersFlag,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "portscope: interrupted")
			return 130
		}
		fmt.Fprintf(stderr, "portscope: %v\n", err)
		return 1
	}

	writer := stdout
	if *outFlag != "" {
		file, createErr := os.Create(*outFlag)
		if createErr != nil {
			fmt.Fprintf(stderr, "portscope: cannot write %s: %v\n", *outFlag, createErr)
			return 2
		}
		defer file.Close()
		writer = file
	}

	if *jsonFlag {
		err = report.WriteJSON(writer, result)
	} else {
		err = report.WriteText(writer, result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "portscope: %v\n", err)
		return 1
	}
	if *outFlag != "" {
		fmt.Fprintf(stderr, "portscope: wrote report to %s (%d open ports)\n", *outFlag, len(result.Open))
	}
	return 0
}
