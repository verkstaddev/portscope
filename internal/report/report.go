// Package report renders scan results as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/verkstaddev/portscope/internal/scan"
)

// Version is the portscope release shown in text reports.
const Version = "0.1.0"

// WriteJSON writes the scan result as indented JSON.
func WriteJSON(w io.Writer, result *scan.ScanResult) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

// WriteText writes a human-readable table followed by a summary line.
func WriteText(w io.Writer, result *scan.ScanResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "portscope %s - %s (%s)\n", Version, result.Target, result.Address)
	fmt.Fprintf(&b, "scanned %d ports - %d workers - %dms timeout\n\n",
		result.PortsScanned, result.Workers, result.TimeoutMS)

	if len(result.Open) == 0 {
		b.WriteString("No open ports found.\n")
	} else {
		portWidth := len("PORT")
		serviceWidth := len("SERVICE")
		noteWidth := len("NOTE")
		for _, open := range result.Open {
			if l := len(portLabel(open.Port)); l > portWidth {
				portWidth = l
			}
			if l := len(open.Service); l > serviceWidth {
				serviceWidth = l
			}
			if l := len(noteLabel(open.Note)); l > noteWidth {
				noteWidth = l
			}
		}
		fmt.Fprintf(&b, "%-*s  %-5s  %-*s  %-*s  %s\n",
			portWidth, "PORT", "STATE", serviceWidth, "SERVICE", noteWidth, "NOTE", "BANNER")
		for _, open := range result.Open {
			fmt.Fprintf(&b, "%-*s  %-5s  %-*s  %-*s  %s\n",
				portWidth, portLabel(open.Port),
				open.State,
				serviceWidth, open.Service,
				noteWidth, noteLabel(open.Note),
				open.Banner)
		}
	}

	fmt.Fprintf(&b, "\n%d open - %d closed or filtered - elapsed %dms - %.0f ports/s\n",
		len(result.Open), result.PortsScanned-len(result.Open), result.ElapsedMS, result.PortsPerSec)
	_, err := io.WriteString(w, b.String())
	return err
}

func portLabel(port int) string {
	return fmt.Sprintf("%d/tcp", port)
}

func noteLabel(note string) string {
	if note == "" {
		return "-"
	}
	return note
}
