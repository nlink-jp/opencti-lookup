package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/nlink-jp/mcp"
	mcpserver "github.com/nlink-jp/mcp/server"

	"github.com/nlink-jp/opencti-lookup/internal/engine"
	"github.com/nlink-jp/pathguard/workdir"
)

// serverName is what initialize reports, and what a client lists the server as.
const serverName = "opencti-lookup"

// Server serves the engine as MCP tools over stdio. The protocol — both eras,
// framing, versions, cancellation — is nlink-jp/mcp's (organization ADR-030);
// this type holds the tools.
type Server struct {
	Eng     Engine
	Version string
	// WorkDirs resolves and judges the directory get_report_file writes into
	// (organization ADR-021 / ADR-022). The zero value refuses every call.
	WorkDirs workdir.Resolver
}

// Serve runs the server until stdin reaches EOF (answering every request that
// arrived), ctx is cancelled, or a write to stdout fails.
func (s *Server) Serve(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if stdin == nil {
		return fmt.Errorf("no input stream: the MCP server reads JSON-RPC from stdin")
	}
	ts, err := s.toolServer()
	if err != nil {
		return err
	}
	return ts.Serve(ctx, stdin, stdout)
}

// toolServer registers toolDefinitions, in order, on a fresh protocol server;
// each handler calls callTool. One is built per Serve.
func (s *Server) toolServer() (*mcpserver.ToolServer, error) {
	ts, err := mcpserver.New(mcpserver.Info{
		Server:       mcp.Implementation{Name: serverName, Version: s.Version},
		Instructions: instructions,
	}, mcpserver.Options{
		// One call at a time, as before the module: the engine's cache and the report-file writes assume it.
		Workers: 1,
		// Calls sent side by side wait, as they did before the module: the
		// default of 16 would refuse the 17th as "server busy".
		QueueDepth: 256,
		Logger:     slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return nil, err
	}
	for _, def := range toolDefinitions() {
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return nil, fmt.Errorf("tool %v: %w", def["name"], err)
		}
		name, okName := def["name"].(string)
		desc, okDesc := def["description"].(string)
		if !okName || !okDesc {
			return nil, fmt.Errorf("tool %v: name and description must be strings", def["name"])
		}
		if err := ts.AddTool(mcpserver.Tool{Name: name, Description: desc, InputSchema: schema}, s.handle); err != nil {
			return nil, err
		}
	}
	return ts, nil
}

// handle runs one tools/call: callTool builds the result, and it is copied
// into the protocol's shape. The protocol layer has already refused an unknown
// tool and arguments that are not an object.
func (s *Server) handle(ctx context.Context, req *mcpserver.Request) (*mcpserver.Result, error) {
	res := s.callTool(ctx, req.Name, req.Arguments, req.Meta)
	out := &mcpserver.Result{IsError: res["isError"] == true}
	// toolText, toolRawText and toolError build content as []map[string]any;
	// anything else is a programming error, not an empty success.
	blocks, ok := res["content"].([]map[string]any)
	if !ok {
		return nil, fmt.Errorf("tool %s: result content is %T", req.Name, res["content"])
	}
	for _, b := range blocks {
		raw, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		out.Content = append(out.Content, raw)
	}
	return out, nil
}

type metaKey struct{}

// requestMeta is the tools/call request's _meta, where a runtime that knows
// the session's work directory names it (jp.nlink/work_dir, ADR-021 §2).
func requestMeta(ctx context.Context) map[string]json.RawMessage {
	m, _ := ctx.Value(metaKey{}).(map[string]json.RawMessage)
	return m
}

// callTool runs one tool by name and wraps its result as tools/call content.
func (s *Server) callTool(ctx context.Context, name string, args json.RawMessage, meta map[string]json.RawMessage) map[string]any {
	result, err := s.dispatch(context.WithValue(ctx, metaKey{}, meta), name, args)
	if err != nil {
		// Tool failures are results, not protocol errors: the model has to see
		// them and decide what to do, and a JSON-RPC error would be swallowed
		// by the client instead.
		return toolError(err)
	}
	// get_usage returns the manual itself, which is Markdown rather than a JSON
	// document. It is told apart here, after dispatch, so that it goes through
	// the same argument check as every other tool.
	if doc, ok := result.(rawText); ok {
		return toolRawText(string(doc))
	}
	result, _ = capStrings(result)
	return toolText(result)
}

// rawText is a tool result that is already the text to return.
type rawText string

// maxResultBytes is the ceiling no tool result may cross. Every client this
// server is used from (gem-agent, lagent, Claude Code) spills a large result
// to a file on its own side, so the ceiling is not the client's budget; it is
// the bound for a result nobody planned for.
const maxResultBytes = 128 << 10

// toolText wraps a payload as MCP text content. A result over the ceiling is
// cut where the cut is clean, and says what it lost: a lookup loses its last
// values, then (for one value) its last items; a search its last rows; an
// object its longest text, then its last external references. A paged list is
// refused instead — dropping rows would make its cursor skip them.
func toolText(v any) map[string]any {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError(fmt.Errorf("encode result: %w", err))
	}
	if len(b) > maxResultBytes {
		trimmed, ok := trimTail(v, len(b)-maxResultBytes)
		if !ok {
			return toolError(&argError{code: CodeTooLarge, msg: fmt.Sprintf(
				"the result is %d bytes, over this server's ceiling of %d; ask for less (a smaller limit, fewer values), or read it whole with the CLI's --json", len(b), maxResultBytes)})
		}
		return toolText(trimmed)
	}
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}},
	}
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

func toolRawText(s string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": s}}}
}

func toolError(err error) map[string]any {
	b, mErr := json.Marshal(structuredError(err))
	text := string(b)
	if mErr != nil {
		text = `{"code":"internal_error","message":"could not encode the error"}`
	}
	return map[string]any{
		"isError": true,
		"content": []map[string]any{{"type": "text", "text": text}},
	}
}
