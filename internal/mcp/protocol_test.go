package mcp

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
)

// famBServe serves a server over a stub engine, so a call that passes the
// argument check is answered without the network.
func famBServe(t *testing.T) serveFunc {
	t.Helper()
	s := &Server{Eng: &stubEngine{}, Version: "v-test"}
	return func(ctx context.Context, in io.Reader, w io.Writer) error {
		return s.Serve(ctx, in, w)
	}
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

// errMessage reads the message of a structured tool error.
func errMessage(t *testing.T, text string) string {
	t.Helper()
	var e struct{ Message string }
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		t.Fatalf("tool error is not structured JSON: %s", text)
	}
	return e.Message
}

// ADR-030 §7: the server against the three probe clients (legacy only,
// dual-era, modern only).
func TestAgainstTheProbeClients(t *testing.T) {
	probeMatrix(t, famBServe(t))
}

// The client that opens the server receives the instructions, whichever era
// it opens in.
func TestOpeningCarriesTheInstructions(t *testing.T) {
	cl := openWith(t, famBServe(t), client.Options{})
	if got := cl.Instructions(); got != instructions {
		t.Errorf("instructions = %q, want the package's instructions", got)
	}
}

// Organization ADR-021 §4: every tool, including those that take no argument,
// refuses an argument it does not declare, by name.
func TestEveryToolRefusesAnUndeclaredArgumentByName(t *testing.T) {
	cl := openWith(t, famBServe(t), client.Options{})
	for _, def := range toolDefinitions() {
		name, _ := def["name"].(string)
		text, isErr := callText(t, cl, name, `{"no_such_argument":1}`)
		if !isErr || !strings.Contains(errMessage(t, text), `unknown field "no_such_argument"`) {
			t.Errorf("%s accepted an undeclared argument: %s", name, text)
		}
	}
}
