package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp"
	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/tooltest"
)

// build returns a function that serves s, for mcptool's tooltest (a server
// is served once, so each open builds a fresh one over the same Server).
func build(s *Server) tooltest.NewServer {
	return func(t testing.TB) *mcptool.Server {
		t.Helper()
		ms, err := s.Build()
		if err != nil {
			t.Fatal(err)
		}
		return ms
	}
}

// openWith serves s over a pipe and opens it with nlink-jp/mcp's client, the
// way a dual-era MCP client does. Nothing here writes the handshake by hand.
func openWith(t *testing.T, s *Server, opts client.Options) *client.Client {
	t.Helper()
	return tooltest.OpenWith(t, build(s), opts)
}

// toolErr runs one tool that must fail and returns its structured error.
func toolErr(t *testing.T, cl *client.Client, tool, args string) *mcptool.Error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var a any
	if args != "" {
		a = json.RawMessage(args)
	}
	res, err := cl.CallTool(ctx, tool, a, nil)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	te, ok := tooltest.ToolError(res)
	if !ok {
		t.Fatalf("%s: not a structured tool error: %+v", tool, res)
	}
	return te
}

// serveOverClient replays newline-separated JSON-RPC requests — the tests'
// own request lines — through cl, a client open on the server, and
// returns the answers in the JSON-RPC shape the tests read. initialize is
// answered from what the client learnt when it opened the server.
// Notifications, ping and the other protocol details (parse errors, unknown
// methods, version negotiation) are the module's to answer and are tested
// there: a line asking for one fails the test rather than being answered
// here, where a test of it would prove nothing.
func serveOverClient(t *testing.T, cl *client.Client, input string) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	sc := bufio.NewScanner(strings.NewReader(input))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(line, &req); err != nil {
			t.Fatalf("not a request: %s", line)
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			t.Fatalf("a notification (%s) is the protocol module's; it is tested there", req.Method)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		answer := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			// Only what the server sent: the instructions are absent when the
			// server sent none.
			result := map[string]any{
				"protocolVersion": cl.Version(),
				"serverInfo":      cl.Server(),
			}
			if s := cl.Instructions(); s != "" {
				result["instructions"] = s
			}
			answer["result"] = result
		case "tools/list":
			list, err := cl.ListTools(ctx)
			if err != nil {
				t.Fatalf("tools/list: %v", err)
			}
			tools := []json.RawMessage{}
			for _, tl := range list.Tools {
				tools = append(tools, tl.Raw)
			}
			answer["result"] = map[string]any{"tools": tools}
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
				Meta      map[string]any  `json:"_meta"`
			}
			_ = json.Unmarshal(req.Params, &p)
			var args any
			if len(p.Arguments) > 0 {
				args = p.Arguments
			}
			// The request's _meta travels as the client sends it.
			res, err := cl.CallTool(ctx, p.Name, args, p.Meta)
			var rpcErr *mcp.Error
			switch {
			case errors.As(err, &rpcErr):
				answer["error"] = map[string]any{"code": rpcErr.Code, "message": rpcErr.Message}
			case err != nil:
				t.Fatalf("tools/call %s: %v", p.Name, err)
			default:
				result := map[string]any{"content": res.Content}
				if res.IsError {
					result["isError"] = true
				}
				answer["result"] = result
			}
		default:
			t.Fatalf("%s is the protocol module's to answer; it is tested there", req.Method)
		}
		cancel()
		b, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(b, '\n'))
	}
	return &out
}

// ADR-030 §7: the server against the three probe clients (legacy only,
// dual-era, modern only).
func TestAgainstTheProbeClients(t *testing.T) {
	tooltest.ProbeMatrix(t, build(&Server{Eng: &stubEngine{}, Version: "v-test"}))
}

// ADR-021 §10: the tool that returns a path (get_report_file) requires
// work_dir, and no schema or description holds a retired spelling. (Closed
// schemas are checked when the tools are registered.)
func TestTheSchemaContract(t *testing.T) {
	ms, err := (&Server{Eng: &stubEngine{}, Version: "v-test"}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tooltest.SchemaContract(t, ms, tooltest.Contract{PathTools: []string{ToolGetReportFile}})
	if len(ms.Tools()) != len(toolDefinitions()) {
		t.Errorf("registered %d tools of %d", len(ms.Tools()), len(toolDefinitions()))
	}
}
