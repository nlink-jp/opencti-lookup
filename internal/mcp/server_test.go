package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/opencti-lookup/internal/config"
	"github.com/nlink-jp/opencti-lookup/internal/engine"
	"github.com/nlink-jp/opencti-lookup/internal/opencti"
)

// stubEngine records what each tool passed and answers with canned values.
type stubEngine struct {
	got    map[string]any
	err    error
	lookup *engine.LookupResult
	rel    *engine.RelatedResult
	entity *engine.Entity
}

func (s *stubEngine) note(k string, v any) {
	if s.got == nil {
		s.got = map[string]any{}
	}
	s.got[k] = v
}

func (s *stubEngine) LookupIOC(_ context.Context, values []string) (*engine.LookupResult, error) {
	s.note("lookup", values)
	if s.lookup != nil {
		return s.lookup, s.err
	}
	return &engine.LookupResult{Results: []engine.IOCResult{{Input: values[0]}}}, s.err
}
func (s *stubEngine) SearchThreats(_ context.Context, q string, types []string, limit int) (*engine.SearchResult, error) {
	s.note("search", fmt.Sprint(q, types, limit))
	return &engine.SearchResult{Query: q, Mode: "exact", Rows: []engine.ThreatRow{}}, s.err
}
func (s *stubEngine) GetEntity(_ context.Context, id string) (*engine.Entity, error) {
	s.note("entity", id)
	if s.entity != nil {
		return s.entity, s.err
	}
	return &engine.Entity{Description: strings.Repeat("d", 5000)}, s.err
}
func (s *stubEngine) GetRelated(_ context.Context, q engine.RelatedQuery) (*engine.RelatedResult, error) {
	s.note("related", q)
	if s.rel != nil {
		return s.rel, s.err
	}
	return &engine.RelatedResult{Rows: []engine.RelatedRow{}}, s.err
}
func (s *stubEngine) GetReports(_ context.Context, id string, limit int, cursor string) (*engine.ReportsResult, error) {
	s.note("reports", fmt.Sprint(id, limit, cursor))
	return &engine.ReportsResult{Containers: []engine.ContainerRow{}}, s.err
}
func (s *stubEngine) ListRecent(_ context.Context, q engine.RecentQuery) (*engine.RecentResult, error) {
	s.note("recent", q)
	return &engine.RecentResult{Type: q.Type, Rows: []engine.RecentRow{}}, s.err
}
func (s *stubEngine) FindFile(_ context.Context, id, name string) (*engine.FileHandle, error) {
	s.note("file", id+"/"+name)
	if s.err != nil {
		return nil, s.err
	}
	return &engine.FileHandle{Of: engine.Ref{ID: "84ec431c-fe0f-4b73-b1b1-bdc344fded85", Name: "R1", Type: "Report"}, File: engine.FileRef{Name: name}}, nil
}
func (s *stubEngine) FetchFile(_ context.Context, h *engine.FileHandle, w io.Writer) (*engine.FileInfo, error) {
	n, _ := io.WriteString(w, "attachment body")
	return &engine.FileInfo{Of: h.Of, Name: h.File.Name, Bytes: int64(n), SHA256: "sha", MimeType: mimeOf(s)}, nil
}
func (s *stubEngine) ServerStatus(context.Context) *engine.Status {
	s.note("status", true)
	return &engine.Status{Version: "6.7.4", VerifiedVersion: "6.7.4"}
}

func mimeOf(*stubEngine) string { return "text/plain" }

// exchange runs the server over the given frames and returns its replies.
func exchange(t *testing.T, eng Engine, frames ...string) []map[string]any {
	t.Helper()
	srv := &Server{Eng: eng, Version: "v-test"}
	out := serveOverClient(t, openWith(t, srv, client.Options{}), strings.Join(frames, "\n"))
	var replies []map[string]any
	dec := json.NewDecoder(out)
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		replies = append(replies, m)
	}
	return replies
}

func callFrame(id int, tool string, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

// toolResult returns the text of a tools/call reply and whether it is an error.
func toolResult(t *testing.T, reply map[string]any) (string, bool) {
	t.Helper()
	res, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", reply)
	}
	content := res["content"].([]any)
	isErr, _ := res["isError"].(bool)
	return content[0].(map[string]any)["text"].(string), isErr
}

func TestProtocol(t *testing.T) {
	r := exchange(t, &stubEngine{},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	if len(r) != 2 {
		t.Fatalf("%d replies: %v", len(r), r)
	}
	info := r[0]["result"].(map[string]any)
	if info["serverInfo"].(map[string]any)["version"] != "v-test" || !strings.Contains(info["instructions"].(string), "get_usage") {
		t.Fatalf("initialize %v", info)
	}
	tools := r[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 9 {
		t.Fatalf("%d tools", len(tools))
	}
	for _, tl := range tools {
		schema := tl.(map[string]any)["inputSchema"].(map[string]any)
		if schema["additionalProperties"] != false {
			t.Errorf("%v: schema not closed", tl.(map[string]any)["name"])
		}
	}
}

func TestToolsPassArguments(t *testing.T) {
	s := &stubEngine{}
	r := exchange(t, s,
		callFrame(1, ToolLookupIOC, `{"values":["192.0.2.10","bad.example.com"]}`),
		callFrame(2, ToolSearchThreats, `{"query":"APT28","types":["intrusion-set"],"limit":5}`),
		callFrame(3, ToolGetEntity, `{"id":"x"}`),
		callFrame(4, ToolGetRelated, `{"id":"x","relationship_types":["uses"],"target_types":["Malware"],"with_descriptions":true,"limit":3,"cursor":"c"}`),
		callFrame(5, ToolGetReports, `{"id":"x","limit":2,"cursor":"c2"}`),
		callFrame(6, ToolServerStatus, `{}`),
		callFrame(7, ToolGetUsage, `null`),
	)
	for i, reply := range r {
		if _, isErr := toolResult(t, reply); isErr {
			t.Errorf("call %d failed: %v", i+1, reply)
		}
	}
	want := map[string]any{
		"lookup":  []string{"192.0.2.10", "bad.example.com"},
		"search":  "APT28[intrusion-set] 5",
		"entity":  "x",
		"related": engine.RelatedQuery{ID: "x", RelationshipTypes: []string{"uses"}, TargetTypes: []string{"Malware"}, WithDescriptions: true, Limit: 3, Cursor: "c"},
		"reports": "x2c2",
		"status":  true,
	}
	for k, v := range want {
		if fmt.Sprint(s.got[k]) != fmt.Sprint(v) {
			t.Errorf("%s got %v, want %v", k, s.got[k], v)
		}
	}
	usage, _ := toolResult(t, r[6])
	if usage != UsageDoc() {
		t.Error("get_usage must return the manual itself")
	}
	entity, _ := toolResult(t, r[2])
	if !strings.Contains(entity, strings.Repeat("d", 5000)) {
		t.Error("a description is carried whole")
	}
}

func TestUndeclaredArgumentsAreRefused(t *testing.T) {
	s := &stubEngine{}
	r := exchange(t, s,
		callFrame(1, ToolGetRelated, `{"id":"x","targettypes":["Malware"]}`),
		callFrame(2, ToolServerStatus, `{"verbose":true}`),
		callFrame(3, ToolLookupIOC, `{"values":"192.0.2.10"}`),
	)
	want := []struct{ arg, msg string }{
		{"targettypes", `unknown argument "targettypes"`},
		{"verbose", `unknown argument "verbose"`},
		{"values", `argument "values" must be an array`},
	}
	for i, reply := range r {
		text, isErr := toolResult(t, reply)
		var e struct {
			Code, Message string
			Details       map[string]any
		}
		_ = json.Unmarshal([]byte(text), &e)
		if !isErr || e.Code != mcptool.CodeInvalidArguments || e.Details["argument"] != want[i].arg || e.Message != want[i].msg {
			t.Errorf("call %d: %s", i+1, text)
		}
	}
	if len(s.got) != 0 {
		t.Fatalf("a refused call reached the engine: %v", s.got)
	}
}

// Every failure keeps its code and message whole: the engine's argument
// refusals become invalid_arguments naming the argument, the engine's and the
// client's other codes stay, and anything else is internal_error.
func TestEngineErrorsKeepTheirCodes(t *testing.T) {
	for _, c := range []struct {
		err       error
		code, arg string
	}{
		{&engine.Error{Code: engine.CodeInvalidArgument, Arg: "limit", Message: "limit must be 1-50 (got 99)"}, mcptool.CodeInvalidArguments, "limit"},
		{&engine.Error{Code: engine.CodeNotFound, Message: "gone"}, engine.CodeNotFound, ""},
		{&config.NotConfiguredError{Missing: []string{"url"}}, engine.CodeNotConfigured, ""},
		{&opencti.Error{Code: opencti.CodeAuthFailed, Message: "no <&> key"}, opencti.CodeAuthFailed, ""},
		{&opencti.Error{Code: opencti.CodeForbidden, Message: "no"}, opencti.CodeForbidden, ""},
		{&opencti.Error{Code: opencti.CodeQueryRejected, Message: "rejected"}, opencti.CodeQueryRejected, ""},
		{&opencti.Error{Code: opencti.CodeUpstreamError, Message: "HTTP 502"}, opencti.CodeUpstreamError, ""},
		{&opencti.Error{Code: opencti.CodeUnreachable, Message: "refused"}, opencti.CodeUnreachable, ""},
		{&opencti.Error{Code: opencti.CodeFileTooLarge, Message: "too large"}, opencti.CodeFileTooLarge, ""},
		{fmt.Errorf("plain"), mcptool.CodeInternal, ""},
	} {
		te := toolErr(t, openWith(t, &Server{Eng: &stubEngine{err: c.err}, Version: "v-test"}, client.Options{}), ToolGetEntity, `{"id":"x"}`)
		var arg any
		if c.arg != "" {
			arg = c.arg
		}
		if te.Code != c.code || te.Details["argument"] != arg || te.Message != c.err.Error() {
			t.Errorf("%T %v: %+v, want %s naming %v", c.err, c.err, te, c.code, arg)
		}
	}
}

func TestOversizedLookupLosesTailValues(t *testing.T) {
	var results []engine.IOCResult
	for i := 0; i < 50; i++ {
		results = append(results, engine.IOCResult{Input: fmt.Sprintf("192.0.2.%d", i), Note: strings.Repeat("n", 999)})
		for j := 0; j < 5; j++ {
			results[i].Indicators = append(results[i].Indicators, engine.Indicator{Name: strings.Repeat("i", 900)})
		}
	}
	r := exchange(t, &stubEngine{lookup: &engine.LookupResult{Results: results}}, callFrame(1, ToolLookupIOC, `{"values":["x"]}`))
	text, isErr := toolResult(t, r[0])
	if isErr || len(text) > maxResultBytes {
		t.Fatalf("isErr=%v len=%d", isErr, len(text))
	}
	var got engine.LookupResult
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) == 50 || len(got.Results) == 0 || got.Results[0].Input != "192.0.2.0" {
		t.Fatalf("%d results kept", len(got.Results))
	}
	note := strings.Join(got.Notes, " ")
	if !strings.Contains(note, "values omitted for size") || !strings.Contains(note, "192.0.2.49") {
		t.Fatalf("the dropped values are not named: %q", note)
	}
}

func TestOversizedPagedListIsRefused(t *testing.T) {
	rows := make([]engine.RelatedRow, 0, 300)
	for i := 0; i < 300; i++ {
		rows = append(rows, engine.RelatedRow{Description: strings.Repeat("r", 900), Other: engine.Ref{Name: strings.Repeat("o", 200)}})
	}
	r := exchange(t, &stubEngine{rel: &engine.RelatedResult{Rows: rows}}, callFrame(1, ToolGetRelated, `{"id":"x"}`))
	text, isErr := toolResult(t, r[0])
	if !isErr || !strings.Contains(text, CodeTooLarge) || !strings.Contains(text, "limit") {
		t.Fatalf("%v %s", isErr, text)
	}
}

func TestUpsertDropped(t *testing.T) {
	n := upsertDropped(nil, "rows omitted: ", "1")
	n = upsertDropped(n, "rows omitted: ", "1")
	n = upsertDropped(n, "values: ", "a")
	n = upsertDropped(n, "values: ", "b")
	if strings.Join(n, "|") != "rows omitted: 2|values: a, b" {
		t.Fatalf("%q", n)
	}
}

// One object larger than the ceiling is still answered: its longest text is
// cut and the cut is named, with where to read it whole.
func TestOversizedEntityIsShortened(t *testing.T) {
	big := &engine.Entity{Name: "R", Description: strings.Repeat("報", 70_000)} // ~210 KB
	r := exchange(t, &stubEngine{entity: big}, callFrame(1, ToolGetEntity, `{"id":"x"}`))
	text, isErr := toolResult(t, r[0])
	if isErr || len(text) > maxResultBytes {
		t.Fatalf("isErr=%v len=%d: %.200s", isErr, len(text), text)
	}
	var got engine.Entity
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got.Description, "…") || !strings.HasPrefix(got.Description, "報") {
		t.Fatal("the description was not cut on a rune boundary")
	}
	if len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "description shortened") || !strings.Contains(got.Notes[0], "entity --json") {
		t.Fatalf("notes %v", got.Notes)
	}
}

func TestOversizedSingleLookupLosesTailItems(t *testing.T) {
	one := engine.IOCResult{Input: "192.0.2.10", Found: true}
	for i := 0; i < 60; i++ {
		one.Indicators = append(one.Indicators, engine.Indicator{Name: fmt.Sprint(i), Pattern: strings.Repeat("p", 4000)})
	}
	r := exchange(t, &stubEngine{lookup: &engine.LookupResult{Results: []engine.IOCResult{one}}}, callFrame(1, ToolLookupIOC, `{"values":["192.0.2.10"]}`))
	text, isErr := toolResult(t, r[0])
	if isErr || len(text) > maxResultBytes {
		t.Fatalf("isErr=%v len=%d", isErr, len(text))
	}
	var got engine.LookupResult
	_ = json.Unmarshal([]byte(text), &got)
	n := len(got.Results[0].Indicators)
	if n == 0 || n == 60 || got.Results[0].Indicators[0].Name != "0" {
		t.Fatalf("%d indicators kept", n)
	}
	if note := strings.Join(got.Notes, " "); !strings.Contains(note, fmt.Sprintf("indicators omitted for size from 192.0.2.10 (the CLI's ioc --json lists them all): %d", 60-n)) {
		t.Fatalf("notes %q", note)
	}
}

// When external references are the weight, they go first; the description,
// which is short, stays whole (the second pre-release review found it emptied).
func TestOversizedEntityDropsReferencesBeforeAShortDescription(t *testing.T) {
	big := &engine.Entity{Name: "R", Description: strings.Repeat("d", 3000)}
	for i := 0; i < 100; i++ {
		big.ExternalRefs.Items = append(big.ExternalRefs.Items, engine.ExternalRef{Source: "s", Description: strings.Repeat("e", 2000)})
	}
	big.ExternalRefs.Total = 100
	r := exchange(t, &stubEngine{entity: big}, callFrame(1, ToolGetEntity, `{"id":"x"}`))
	text, isErr := toolResult(t, r[0])
	if isErr || len(text) > maxResultBytes {
		t.Fatalf("isErr=%v len=%d", isErr, len(text))
	}
	var got engine.Entity
	_ = json.Unmarshal([]byte(text), &got)
	if got.Description != strings.Repeat("d", 3000) {
		t.Fatalf("the description was cut (%d bytes) while references were the weight", len(got.Description))
	}
	if n := len(got.ExternalRefs.Items); n == 0 || n == 100 || got.ExternalRefs.Total != 100 {
		t.Fatalf("%d references kept of %d", n, got.ExternalRefs.Total)
	}
	if len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "external references omitted") {
		t.Fatalf("notes %v", got.Notes)
	}
}
