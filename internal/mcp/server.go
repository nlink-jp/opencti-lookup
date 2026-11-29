package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/workdir"

	"github.com/nlink-jp/opencti-lookup/internal/engine"
)

// serverName is what initialize reports, and what a client lists the server as.
const serverName = "opencti-lookup"

// Server holds the tools' dependencies. Build makes the MCP server over it.
// The protocol — both eras, framing, versions, cancellation — is
// nlink-jp/mcp's (organization ADR-030, ADR-0001); the tool conventions —
// argument decoding, structured errors, results, the work directory,
// serving — are nlink-jp/mcptool's (organization ADR-031, ADR-0002).
type Server struct {
	Eng     Engine
	Version string
	// WorkDirs resolves and judges the directory get_report_file writes into
	// (organization ADR-021 / ADR-022). The zero value refuses every call.
	WorkDirs workdir.Resolver
	// Log receives the protocol layer's diagnostics (Warn and above); nil
	// means os.Stderr. stdout belongs to the JSON-RPC stream.
	Log io.Writer
}

// Build returns the MCP server, its tools registered in toolDefinitions'
// order. Serve it with mcptool/serve's Run. Diagnostics (Warn and above) go
// to s.Log, or to os.Stderr: stdout belongs to the JSON-RPC stream.
func (s *Server) Build() (*mcptool.Server, error) {
	ms, err := mcptool.New(mcptool.Info{Name: serverName, Version: s.Version, Instructions: instructions}, mcptool.Options{
		Logger: slog.New(slog.NewTextHandler(s.logTo(), &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return nil, err
	}
	if err := s.register(ms); err != nil {
		return nil, err
	}
	return ms, nil
}

// maxResultBytes is the ceiling no tool result may cross. Every client this
// server is used from (gem-agent, lagent, Claude Code) spills a large result
// to a file on its own side, so the ceiling is not the client's budget; it is
// the bound for a result nobody planned for.
const maxResultBytes = 128 << 10

// capped encodes a payload as the text mcptool sends: one line, HTML
// characters kept (onLine). What is measured against the ceiling is that text
// escaped once more, as it travels inside the JSON-RPC response; the text
// returned is the very bytes measured. A result over the ceiling is cut where
// the cut is clean, and says what it lost: a lookup loses its last values,
// then (for one value) its last items; a search its last rows; an object its
// longest text, then its last external references. A paged list is refused
// instead — dropping rows would make its cursor skip them.
func capped(v any) (any, error) {
	for {
		b, err := onLine(v)
		if err != nil {
			return nil, mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
		}
		wire, err := onLine(string(b))
		if err != nil {
			return nil, mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
		}
		if len(wire) <= maxResultBytes {
			return mcptool.Text(string(b)), nil
		}
		trimmed, ok := trimTail(v, len(wire)-maxResultBytes)
		if !ok {
			return nil, mcptool.NewError(CodeTooLarge, fmt.Sprintf(
				"the result is %d bytes, over this server's ceiling of %d; ask for less (a smaller limit, fewer values), or read it whole with the CLI's --json", len(wire), maxResultBytes))
		}
		v = trimmed
	}
}

// onLine encodes v as mcptool writes a value: one line, HTML characters kept,
// no trailing newline.
func onLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// trimTail makes a result smaller by one clean step and says so in its notes;
// over is how many bytes too large it is. It reports false when nothing can
// be dropped cleanly.
func trimTail(v any, over int) (any, bool) {
	switch r := v.(type) {
	case *engine.LookupResult:
		if len(r.Results) > 1 {
			dropped := r.Results[len(r.Results)-1]
			r.Results = r.Results[:len(r.Results)-1]
			r.Notes = upsertDropped(r.Notes, "values omitted for size (look them up again on their own): ", dropped.Input)
			return r, true
		}
		if len(r.Results) == 1 {
			one := &r.Results[0]
			prefix := "omitted for size from " + one.Input + " (the CLI's ioc --json lists them all): "
			switch {
			case len(one.Indicators) > 0:
				one.Indicators = one.Indicators[:len(one.Indicators)-1]
				r.Notes = upsertDropped(r.Notes, "indicators "+prefix, "1")
			case len(one.PatternMentions) > 0:
				one.PatternMentions = one.PatternMentions[:len(one.PatternMentions)-1]
				r.Notes = upsertDropped(r.Notes, "pattern mentions "+prefix, "1")
			case len(one.Sightings) > 0:
				one.Sightings = one.Sightings[:len(one.Sightings)-1]
				r.Notes = upsertDropped(r.Notes, "sightings "+prefix, "1")
			case len(one.Observables) > 1:
				one.Observables = one.Observables[:len(one.Observables)-1]
				r.Notes = upsertDropped(r.Notes, "observables "+prefix, "1")
			default:
				return v, false
			}
			return r, true
		}
	case *engine.SearchResult:
		if len(r.Rows) <= 1 {
			return v, false
		}
		r.Rows = r.Rows[:len(r.Rows)-1]
		r.MoreRanked = r.MoreRanked || r.Mode == "fulltext"
		r.Notes = upsertDropped(r.Notes, "rows omitted for size from the end of this list: ", "1")
		return r, true
	case *engine.Entity:
		// Cut the largest of the three parts that can grow — the description,
		// the pattern, the external references taken together — one step at a
		// time. The part that is the weight goes first, so a short description
		// is never emptied to make room for references that were the real
		// weight (the second pre-release review found exactly that).
		const whole = " (the CLI's entity --json returns it whole)"
		refs := 0
		for _, x := range r.ExternalRefs.Items {
			refs += len(x.Source) + len(x.URL) + len(x.ExternalID) + len(x.Description) + 64
		}
		switch {
		case len(r.ExternalRefs.Items) > 0 && refs >= len(r.Description) && refs >= len(r.Pattern):
			r.ExternalRefs.Items = r.ExternalRefs.Items[:len(r.ExternalRefs.Items)-1]
			r.Notes = upsertDropped(r.Notes, "external references omitted for size"+whole+": ", "1")
		case len(r.Description) > 1024 && len(r.Description) >= len(r.Pattern):
			r.Description, r.Notes = shorten(r.Description, over, "description", whole, r.Notes)
		case len(r.Pattern) > 1024:
			r.Pattern, r.Notes = shorten(r.Pattern, over, "pattern", whole, r.Notes)
		case len(r.ExternalRefs.Items) > 0:
			r.ExternalRefs.Items = r.ExternalRefs.Items[:len(r.ExternalRefs.Items)-1]
			r.Notes = upsertDropped(r.Notes, "external references omitted for size"+whole+": ", "1")
		default:
			return v, false
		}
		return r, true
	}
	return v, false
}

// shorten cuts s by at least over bytes (plus room for the note), on a rune
// boundary, and records the cut once with the original length.
func shorten(s string, over int, field, whole string, notes []string) (string, []string) {
	keep := len(s) - over - 512
	if keep < 0 {
		keep = 0
	}
	for keep > 0 && !utf8.RuneStart(s[keep]) {
		keep--
	}
	prefix := field + " shortened to fit this server's 128 KB ceiling" + whole + "; original length "
	for _, n := range notes {
		if strings.HasPrefix(n, prefix) {
			return s[:keep] + "…", notes
		}
	}
	return s[:keep] + "…", append(notes, fmt.Sprintf("%s%d bytes", prefix, len(s)))
}

// upsertDropped keeps one note per kind of omission and grows it.
func upsertDropped(notes []string, prefix, item string) []string {
	for i, n := range notes {
		if strings.HasPrefix(n, prefix) {
			rest := strings.TrimPrefix(n, prefix)
			if item == "1" {
				var count int
				if _, err := fmt.Sscanf(rest, "%d", &count); err == nil {
					notes[i] = fmt.Sprintf("%s%d", prefix, count+1)
					return notes
				}
			}
			notes[i] = n + ", " + item
			return notes
		}
	}
	return append(notes, prefix+item)
}

// logTo is where the protocol layer's diagnostics go.
func (s *Server) logTo() io.Writer {
	if s.Log != nil {
		return s.Log
	}
	return os.Stderr
}
