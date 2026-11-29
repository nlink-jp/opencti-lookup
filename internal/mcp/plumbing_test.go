package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/pathguard"
	pgwd "github.com/nlink-jp/pathguard/workdir"

	"github.com/nlink-jp/opencti-lookup/internal/engine"
	"github.com/nlink-jp/opencti-lookup/internal/opencti"
	"github.com/nlink-jp/opencti-lookup/internal/save"
)

// A required argument left out is mcptool's missing_argument naming the
// first of the tool's required arguments.
func TestARequiredArgumentLeftOutIsNamed(t *testing.T) {
	cl := openWith(t, stubServer(t), client.Options{})
	n := 0
	for _, def := range toolDefinitions() {
		schema, _ := def["inputSchema"].(map[string]any)
		req, _ := schema["required"].([]string)
		if len(req) == 0 {
			continue
		}
		n++
		name, _ := def["name"].(string)
		te := toolErr(t, cl, name, `{}`)
		if te.Code != mcptool.CodeMissingArgument || te.Details["argument"] != req[0] || te.Message != `missing required argument "`+req[0]+`"` {
			t.Errorf("%s with no arguments: %+v, want missing_argument naming %s", name, te, req[0])
		}
	}
	if n < 5 {
		t.Fatalf("only %d tools have required arguments", n)
	}
}

// The work-directory refusals are pathguard's, whole: code, message and
// details, as a resolver built with the same options gives them.
func TestWorkDirRefusalsArePathguardsWhole(t *testing.T) {
	configDir := t.TempDir()
	locked := t.TempDir()
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	opts := pgwd.Options{
		Protected:    []pathguard.Place{pathguard.ServerDir(configDir, "which holds the OpenCTI token")},
		RequiredHint: "The attachment is written there and returned as a path.",
	}
	ref := pgwd.NewResolver(opts)
	cl := openWith(t, serverWith(&stubEngine{}, configDir), client.Options{})
	for _, dir := range []string{"", "relative/dir", filepath.Join(t.TempDir(), "missing"), configDir, locked} {
		_, want := ref.Resolve(dir, nil)
		var pe *pgwd.Error
		if want == nil || !asPG(want, &pe) {
			if dir == locked && os.Geteuid() == 0 {
				continue // root writes anywhere
			}
			t.Fatalf("pathguard accepted %q: %v", dir, want)
		}
		args, _ := json.Marshal(map[string]any{"id": "r1", "name": "a.pdf", "work_dir": dir})
		if dir == "" {
			args = []byte(`{"id":"r1","name":"a.pdf"}`)
		}
		te := toolErr(t, cl, ToolGetReportFile, string(args))
		gotDetails, _ := json.Marshal(te.Details)
		wantDetails, _ := json.Marshal(pe.Details)
		if te.Code != pe.Code || te.Message != pe.Message || string(gotDetails) != string(wantDetails) {
			t.Errorf("work_dir %q: %+v, want %s %q %s", dir, te, pe.Code, pe.Message, wantDetails)
		}
	}
}

func asPG(err error, target **pgwd.Error) bool {
	e, ok := err.(*pgwd.Error)
	if ok {
		*target = e
	}
	return ok
}

// The work directory named in _meta is where the file is written.
func TestTheMetaWorkDirIsWhereTheFileGoes(t *testing.T) {
	work := t.TempDir()
	srv := serverWith(&stubEngine{}, t.TempDir())
	frame := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"id":"r1","name":"a.pdf"},"_meta":{%q:%q}}}`,
		ToolGetReportFile, pgwd.MetaKey, work)
	text, isErr := toolResult(t, run(t, srv, frame)[0])
	var got struct {
		AbsPath string `json:"abs_path"`
	}
	_ = json.Unmarshal([]byte(text), &got)
	real, _ := filepath.EvalSymlinks(work)
	if isErr || filepath.Dir(got.AbsPath) != real {
		t.Fatalf("_meta work_dir: abs_path %q, want a file directly under %s (%s)", got.AbsPath, work, text)
	}
	if _, err := os.Stat(got.AbsPath); err != nil {
		t.Errorf("the file is not there: %v", err)
	}
}

// A paged list over the ceiling is refused, worded with the length of the
// text as it would have been sent.
func TestTooLargeNamesTheLengthAsSent(t *testing.T) {
	mk := func() *engine.RelatedResult {
		rows := make([]engine.RelatedRow, 0, 300)
		for i := 0; i < 300; i++ {
			rows = append(rows, engine.RelatedRow{Description: strings.Repeat(`"`, 450), Other: engine.Ref{Name: "o"}})
		}
		return &engine.RelatedResult{Rows: rows}
	}
	v, _ := capStrings(mk())
	b, _ := onLine(v)
	wire, _ := onLine(string(b))
	want := fmt.Sprintf("the result is %d bytes, over this server's ceiling of %d; ask for less (a smaller limit, fewer values), or read it whole with the CLI's --json", len(wire), maxResultBytes)
	te := toolErr(t, openWith(t, &Server{Eng: &stubEngine{rel: mk()}, Version: "v"}, client.Options{}), ToolGetRelated, `{"id":"x"}`)
	if te.Code != CodeTooLarge || te.Message != want {
		t.Errorf("%+v, want %q", te, want)
	}
}

// The ceiling is measured on the text as sent: escaped once more inside the
// response. A description of quotes whose one-line text fits, but whose
// escaped text does not, is shortened.
func TestTheCeilingMeasuresTheEscapedText(t *testing.T) {
	desc := strings.Repeat(`"`, 40000)
	if inner, _ := onLine(desc); len(inner) > maxResultBytes {
		t.Fatalf("setup: the one-line text %d already crosses %d", len(inner), maxResultBytes)
	}
	s := &Server{Eng: &stubEngine{entity: &engine.Entity{Description: desc}}, Version: "v"}
	text, isErr := callText(t, openWith(t, s, client.Options{}), ToolGetEntity, `{"id":"x"}`)
	var got struct {
		Description string   `json:"description"`
		Notes       []string `json:"notes"`
	}
	_ = json.Unmarshal([]byte(text), &got)
	if isErr || len(got.Description) >= len(desc) || !strings.Contains(strings.Join(got.Notes, " "), "description") {
		t.Errorf("a description over the ceiling as sent was not shortened: %d chars, notes %v", len(got.Description), got.Notes)
	}
	if wire, _ := onLine(text); len(wire) > maxResultBytes {
		t.Errorf("the answer as sent is %d bytes, over %d", len(wire), maxResultBytes)
	}
}

// Result values arrive as mcptool writes them: < > & kept; and a string no
// field carries whole is shortened to the budget and named.
func TestResultsAreUnescapedAndBudgeted(t *testing.T) {
	s := &Server{Eng: &stubEngine{entity: &engine.Entity{Name: "a<b>&c", CreatedBy: strings.Repeat("x", 3000)}}, Version: "v"}
	text, isErr := callText(t, openWith(t, s, client.Options{}), ToolGetEntity, `{"id":"x"}`)
	if isErr || !strings.Contains(text, `"name":"a<b>&c"`) {
		t.Errorf("the name did not arrive as written: %s", text)
	}
	var got struct {
		CreatedBy string   `json:"created_by"`
		Notes     []string `json:"notes"`
	}
	_ = json.Unmarshal([]byte(text), &got)
	// 1000 characters and the ellipsis: the figure usage.md states.
	if len([]rune(got.CreatedBy)) != 1000+1 || !strings.Contains(strings.Join(got.Notes, " "), "created_by") {
		t.Errorf("created_by of 3000 characters was not budgeted: %d, notes %v", len(got.CreatedBy), got.Notes)
	}
}

// callText calls one tool with raw arguments and returns its first text block
// and isError.
func callText(t *testing.T, cl *client.Client, tool, args string) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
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

// A link already standing at the saved name, pointing into a protected
// place, is refused before anything is written: pathguard's reason and
// sentence, with the path judged.
func TestALinkAtTheSavedNameIsRefused(t *testing.T) {
	configDir, work := t.TempDir(), t.TempDir()
	secret := filepath.Join(configDir, "config.toml")
	if err := os.WriteFile(secret, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := save.FileName("84ec431c-fe0f-4b73-b1b1-bdc344fded85", "a.pdf")
	if err := os.Symlink(secret, filepath.Join(work, name)); err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal(map[string]any{"id": "r1", "name": "a.pdf", "work_dir": work})
	te := toolErr(t, openWith(t, serverWith(&stubEngine{}, configDir), client.Options{}), ToolGetReportFile, string(args))
	path, _ := te.Details["path"].(string)
	reason, why := pgwd.NewResolver(pgwd.Options{
		Protected: []pathguard.Place{pathguard.ServerDir(configDir, "which holds the OpenCTI token")},
	}).LocalPath(path, path)
	if te.Code != pgwd.CodeDenied || filepath.Base(path) != name || why == "" || te.Message != why || te.Details["reason"] != reason {
		t.Errorf("%+v, want %s %q with reason %q and the path judged", te, pgwd.CodeDenied, why, reason)
	}
	if b, _ := os.ReadFile(secret); string(b) != "token" {
		t.Errorf("the protected file was written through the link: %q", b)
	}
}

// An error's text arrives as mcptool writes it: one line, code first, and
// < > & kept.
func TestErrorTextIsUnescaped(t *testing.T) {
	s := &Server{Eng: &stubEngine{err: &opencti.Error{Code: opencti.CodeAuthFailed, Message: "no <&> key"}}, Version: "v"}
	text, isErr := callText(t, openWith(t, s, client.Options{}), ToolGetEntity, `{"id":"x"}`)
	if !isErr || !strings.HasPrefix(text, `{"code":"`+opencti.CodeAuthFailed+`","message":"no <&> key"`) {
		t.Errorf("error text = %s", text)
	}
}
