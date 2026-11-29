package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"
)

// stubServer is a server over a stub engine, so a call that passes the
// argument check is answered without the network.
func stubServer(t *testing.T) *Server {
	t.Helper()
	return &Server{Eng: &stubEngine{}, Version: "v-test"}
}

// callText calls one tool with raw arguments and returns its first text block
// and isError.
func callText(t *testing.T, cl *client.Client, tool, args string) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := cl.CallTool(ctx, tool, json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var block struct{ Text string }
	if len(res.Content) == 0 || json.Unmarshal(res.Content[0], &block) != nil {
		t.Fatalf("%s: content = %v", tool, res.Content)
	}
	return block.Text, res.IsError
}

// The client that opens the server receives the instructions, whichever era
// it opens in.
func TestOpeningCarriesTheInstructions(t *testing.T) {
	cl := openWith(t, stubServer(t), client.Options{})
	if got := cl.Instructions(); got != instructions {
		t.Errorf("instructions = %q, want the package's instructions", got)
	}
}

// Organization ADR-021 §4: every tool, including those that take no argument,
// refuses an argument it does not declare, by name (mcptool, ADR-0002).
func TestEveryToolRefusesAnUndeclaredArgumentByName(t *testing.T) {
	cl := openWith(t, stubServer(t), client.Options{})
	for _, def := range toolDefinitions() {
		name, _ := def["name"].(string)
		te := toolErr(t, cl, name, `{"no_such_argument":1}`)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != "no_such_argument" ||
			te.Message != `unknown argument "no_such_argument"` {
			t.Errorf("%s: %+v", name, te)
		}
	}
}

// The schema names each argument exactly. Every declared argument, spelt with
// a capital first letter, is refused by name.
func TestAnArgumentInAnotherCaseIsRefused(t *testing.T) {
	cl := openWith(t, stubServer(t), client.Options{})
	for _, def := range toolDefinitions() {
		name, _ := def["name"].(string)
		schema, _ := def["inputSchema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		for prop, spec := range props {
			other := strings.ToUpper(prop[:1]) + prop[1:]
			if other == prop {
				continue
			}
			v := `"x"`
			if m, ok := spec.(map[string]any); ok {
				switch m["type"] {
				case "integer", "number":
					v = "1"
				case "boolean":
					v = "true"
				case "array":
					v = "[]"
				case "object":
					v = "{}"
				}
			}
			te := toolErr(t, cl, name, `{"`+other+`":`+v+`}`)
			if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != other || te.Message != `unknown argument "`+other+`"` {
				t.Errorf("%s accepted %q for %q: %+v", name, other, prop, te)
			}
		}
	}
}
