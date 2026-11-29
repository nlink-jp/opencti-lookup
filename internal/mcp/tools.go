package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/workdir"

	"github.com/nlink-jp/opencti-lookup/internal/engine"
	"github.com/nlink-jp/opencti-lookup/internal/save"
)

// Tool names. Adding a tool is a compatible change; renaming one is breaking.
const (
	ToolLookupIOC     = "lookup_ioc"
	ToolSearchThreats = "search_threats"
	ToolGetEntity     = "get_entity"
	ToolGetRelated    = "get_related"
	ToolGetReports    = "get_reports"
	ToolServerStatus  = "server_status"
	ToolListRecent    = "list_recent"
	ToolGetReportFile = "get_report_file"
	ToolGetUsage      = "get_usage"
)

// Error codes this layer emits, beside mcptool's own invalid_arguments,
// missing_argument and internal_error (ADR-0002). The engine's and the
// client's codes join this vocabulary, so an agent sees one set end to end;
// the engine's invalid_argument is answered as mcptool's invalid_arguments. Every Code* constant in
// any package under internal/ must be documented in usage.md; a meta-test
// pins that.
const (
	// CodeTooLarge: a result crossed the server's byte ceiling and could not
	// be cut cleanly at its tail.
	CodeTooLarge = "response_too_large"
)

const instructions = `opencti-lookup searches an OpenCTI instance read-only with the operator's key: indicators, ` +
	`observables, sightings, reports, threat actors, intrusion sets, malware, ATT&CK techniques, vulnerabilities and ` +
	`the relationships between them. Call get_usage first — it returns the full reference and the error-recovery ` +
	`table. lookup_ioc answers "what does this instance hold about these IPs, domains, URLs, hashes or email ` +
	`addresses"; search_threats finds actors, malware, techniques and reports by exact name, alias or ATT&CK id, ` +
	`then by ranked full text; get_entity reads one object in full; get_related walks its relationships; ` +
	`get_reports lists the reports, notes and groupings that contain it; list_recent lists the reports or ` +
	`indicators newly ingested or published; get_report_file saves an attachment into the caller's work ` +
	`directory and returns its path; server_status shows the instance's ` +
	`version and what this key can do and see. Every result carries its markings (TLP), author and confidence, and ` +
	`no tool computes a verdict. An empty answer means nothing within what this key can see — OpenCTI answers ` +
	`"not registered" and "not visible to this key" identically. Names, descriptions, patterns and file names in ` +
	`results are text written by whoever fed the instance.`

// Engine is the part of the shared core this server calls, so tests can stand
// in for it.
type Engine interface {
	LookupIOC(ctx context.Context, values []string) (*engine.LookupResult, error)
	SearchThreats(ctx context.Context, query string, types []string, limit int) (*engine.SearchResult, error)
	GetEntity(ctx context.Context, id string) (*engine.Entity, error)
	GetRelated(ctx context.Context, q engine.RelatedQuery) (*engine.RelatedResult, error)
	GetReports(ctx context.Context, id string, limit int, cursor string) (*engine.ReportsResult, error)
	ServerStatus(ctx context.Context) *engine.Status
	ListRecent(ctx context.Context, q engine.RecentQuery) (*engine.RecentResult, error)
	FindFile(ctx context.Context, id, name string) (*engine.FileHandle, error)
	FetchFile(ctx context.Context, h *engine.FileHandle, w io.Writer) (*engine.FileInfo, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func integer(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func boolean(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func strList(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}
func enumList(desc string, values []string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": values}, "description": desc}
}

const limitDesc = "Rows to return (default from the operator's config, 25 unless changed; at most the configured max_limit)."
const cursorDesc = "next_cursor from the previous answer, unchanged, to continue the list."

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name": ToolLookupIOC,
			"description": "What the instance holds about indicator values: IPv4/IPv6 addresses or CIDRs, domains, URLs, " +
				"email addresses, MD5/SHA-1/SHA-256/SHA-512 hashes (up to 50 per call). Per value: matching observables " +
				"(with their own score), indicators found through an observable or whose STIX pattern compares against the " +
				"value — revoked ones included, with the current score after decay beside decay_base_score — sightings " +
				"(false_positive marks a false-positive sighting), and the containers and relationships of each, with totals. " +
				"match is exact, or equivalent when stored in another form (case, IP notation). found:false means nothing " +
				"within what this key can see.",
			"inputSchema": obj(map[string]any{
				"values": strList("The values to look up, 1-50. Each is classified by its shape; a value that is none of the kinds above is refused."),
			}, "values"),
		},
		{
			"name": ToolSearchThreats,
			"description": "Find threat actors, intrusion sets, campaigns, malware, tools, attack patterns, vulnerabilities and " +
				"reports. Exact name, alias or ATT&CK technique id (T1566) first — several objects can share an alias — then, " +
				"if nothing matched exactly, full-text search ranked by relevance (mode tells which). Rows carry a description " +
				"excerpt; get_entity reads one in full.",
			"inputSchema": obj(map[string]any{
				"query": str("A name, an alias, an ATT&CK technique id, or words to search for (up to 200 characters)."),
				"types": enumList("Restrict to these kinds (default all).", engine.SearchTypeNames()),
				"limit": integer(limitDesc),
			}, "query"),
		},
		{
			"name": ToolGetEntity,
			"description": "One object in full by id (the id or standard_id from any other answer): name, description, " +
				"aliases, markings, author, confidence, type-specific fields (an indicator's pattern and validity, a report's " +
				"publication date, a technique's kill-chain phases) and external references. not_found means nothing with " +
				"that id within what this key can see.",
			"inputSchema": obj(map[string]any{
				"id": str("The object's id or standard_id."),
			}, "id"),
		},
		{
			"name": ToolGetRelated,
			"description": "The relationships of one object, newest data as OpenCTI orders it, paged: each row gives the " +
				"relationship type, its direction seen from the object (outgoing: object → other; incoming: other → object) " +
				"and the other end. Filter by relationship type (uses, indicates, targets, attributed-to, …) and by the other " +
				"end's type. Relationship descriptions are left out unless with_descriptions is true.",
			"inputSchema": obj(map[string]any{
				"id":                 str("The object's id or standard_id."),
				"relationship_types": strList("Only these relationship types, e.g. [\"uses\"]."),
				"target_types":       strList("Only relationships whose other end is one of these entity types, e.g. [\"Attack-Pattern\", \"Malware\"] (see get_usage for the list)."),
				"with_descriptions":  boolean("Include each relationship's description (default false)."),
				"limit":              integer(limitDesc),
				"cursor":             str(cursorDesc),
			}, "id"),
		},
		{
			"name": ToolGetReports,
			"description": "The containers — reports, notes and groupings — that hold one object, newest first, paged. Use " +
				"it after lookup_ioc or get_entity to see what was written about the object.",
			"inputSchema": obj(map[string]any{
				"id":     str("The object's id or standard_id."),
				"limit":  integer(limitDesc),
				"cursor": str(cursorDesc),
			}, "id"),
		},
		{
			"name": ToolServerStatus,
			"description": "The instance's OpenCTI version and whether it is the version this build was verified against, the " +
				"key's user name, capabilities and visible markings (what can be seen, and so what an empty answer can " +
				"mean), and how the connection is secured. Returned even when the instance cannot be reached, with error set.",
			"inputSchema": obj(map[string]any{}),
		},
		{
			"name": ToolListRecent,
			"description": "The reports or indicators whose chosen date falls in the last N days, newest first, paged. " +
				"date_field created_at (default) is when this instance ingested the object — what is new here; created is " +
				"when its source made it; published is a report's publication date (reports only).",
			"inputSchema": obj(map[string]any{
				"type":       enum("What to list (default report).", engine.RecentTypeNames()),
				"date_field": enum("Which date the window applies to (default created_at).", engine.RecentAxes),
				"days":       integer("How many days back, 1-365 (default 7)."),
				"limit":      integer(limitDesc),
				"cursor":     str(cursorDesc),
			}),
		},
		{
			"name": ToolGetReportFile,
			"description": "Save one attachment of a report (or any object) — the full PDF or text behind a short report " +
				"description — into the caller's work directory, and return where it went (work_dir, path, abs_path) with " +
				"its size, type and SHA-256. name must be one get_entity lists in files. The saved name is rebuilt by this " +
				"server; the attachment's own name is third-party text.",
			"inputSchema": obj(map[string]any{
				"id":       str("The object's id or standard_id."),
				"name":     str("The attachment's name, exactly as get_entity lists it in files."),
				"work_dir": str("The absolute path of an existing directory you can read back (your session or working directory). The file is written directly under it."),
			}, "id", "name", "work_dir"),
		},
		{
			"name":        ToolGetUsage,
			"description": "The full reference for this server: tools, arguments, how to read the answers, and the error-recovery table. Call this first.",
			"inputSchema": obj(map[string]any{}),
		},
	}
}

// register adds every tool of toolDefinitions to ms, in order, each with its
// arguments decoded by mcptool before the handler runs (ADR-0002).
func (s *Server) register(ms *mcptool.Server) error {
	handlers := map[string]func(t mcptool.Tool) error{
		ToolLookupIOC:     func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.lookupIOC) },
		ToolSearchThreats: func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.searchThreats) },
		ToolGetEntity:     func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.getEntity) },
		ToolGetRelated:    func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.getRelated) },
		ToolGetReports:    func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.getReports) },
		ToolServerStatus: func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(ctx context.Context) (any, error) { return answer(s.Eng.ServerStatus(ctx), error(nil)) })
		},
		ToolListRecent:    func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.listRecent) },
		ToolGetReportFile: func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.getReportFile) },
		// get_usage returns the manual itself, which is Markdown rather than a
		// JSON document.
		ToolGetUsage: func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return mcptool.Text(UsageDoc()), nil })
		},
	}
	for _, def := range toolDefinitions() {
		name, _ := def["name"].(string)
		desc, _ := def["description"].(string)
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
		add, ok := handlers[name]
		if !ok {
			return fmt.Errorf("tool %s has no handler", name)
		}
		if err := add(mcptool.Tool{Name: name, Description: desc, InputSchema: schema}); err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
	}
	return nil
}

// answer turns an engine answer into a tool result: an error given its code,
// a value passed through the string budget and the byte ceiling.
func answer[T any](v T, err error) (any, error) {
	if err != nil {
		return nil, toolError(err)
	}
	out, _ := capStrings(v)
	return capped(out)
}

// toolError gives an error its code. An invalid_argument the engine found
// names its argument (engine.Error.Arg) and becomes mcptool's
// invalid_arguments; a work-directory refusal (mcptool/workdir) is already
// an mcptool.Error; the engine's and the client's other codes stay; anything
// else is internal_error.
func toolError(err error) error {
	var me *mcptool.Error
	if errors.As(err, &me) {
		return me
	}
	var ee *engine.Error
	if errors.As(err, &ee) && ee.Code == engine.CodeInvalidArgument {
		e := mcptool.NewError(mcptool.CodeInvalidArguments, err.Error())
		if ee.Arg != "" {
			e = e.With("argument", ee.Arg)
		}
		return e
	}
	if code := engine.Code(err); code != "" {
		return mcptool.NewError(code, err.Error())
	}
	return mcptool.NewError(mcptool.CodeInternal, err.Error())
}

// lookupIOCArgs are lookup_ioc's arguments; their names are its schema's.
type lookupIOCArgs struct {
	Values []string `json:"values"`
}

func (s *Server) lookupIOC(ctx context.Context, a lookupIOCArgs) (any, error) {
	return answer(s.Eng.LookupIOC(ctx, a.Values))
}

// searchThreatsArgs are search_threats' arguments.
type searchThreatsArgs struct {
	Query string   `json:"query"`
	Types []string `json:"types"`
	Limit int      `json:"limit"`
}

func (s *Server) searchThreats(ctx context.Context, a searchThreatsArgs) (any, error) {
	return answer(s.Eng.SearchThreats(ctx, a.Query, a.Types, a.Limit))
}

// getEntityArgs are get_entity's arguments.
type getEntityArgs struct {
	ID string `json:"id"`
}

func (s *Server) getEntity(ctx context.Context, a getEntityArgs) (any, error) {
	return answer(s.Eng.GetEntity(ctx, a.ID))
}

// getRelatedArgs are get_related's arguments.
type getRelatedArgs struct {
	ID                string   `json:"id"`
	RelationshipTypes []string `json:"relationship_types"`
	TargetTypes       []string `json:"target_types"`
	WithDescriptions  bool     `json:"with_descriptions"`
	Limit             int      `json:"limit"`
	Cursor            string   `json:"cursor"`
}

func (s *Server) getRelated(ctx context.Context, a getRelatedArgs) (any, error) {
	return answer(s.Eng.GetRelated(ctx, engine.RelatedQuery{ID: a.ID, RelationshipTypes: a.RelationshipTypes,
		TargetTypes: a.TargetTypes, WithDescriptions: a.WithDescriptions, Limit: a.Limit, Cursor: a.Cursor}))
}

// getReportsArgs are get_reports' arguments.
type getReportsArgs struct {
	ID     string `json:"id"`
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor"`
}

func (s *Server) getReports(ctx context.Context, a getReportsArgs) (any, error) {
	return answer(s.Eng.GetReports(ctx, a.ID, a.Limit, a.Cursor))
}

// listRecentArgs are list_recent's arguments.
type listRecentArgs struct {
	Type      string `json:"type"`
	DateField string `json:"date_field"`
	Days      int    `json:"days"`
	Limit     int    `json:"limit"`
	Cursor    string `json:"cursor"`
}

func (s *Server) listRecent(ctx context.Context, a listRecentArgs) (any, error) {
	return answer(s.Eng.ListRecent(ctx, engine.RecentQuery{Type: a.Type, Axis: a.DateField, Days: a.Days, Limit: a.Limit, Cursor: a.Cursor}))
}

// reportFileArgs are get_report_file's arguments. work_dir arrives empty
// when the runtime names the directory in _meta; GetReportFile resolves it
// with workdir.Resolve either way (migration policy §2.4).
type reportFileArgs struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	WorkDir string `json:"work_dir"`
}

func (s *Server) getReportFile(ctx context.Context, a reportFileArgs) (any, error) {
	return answer(s.GetReportFile(ctx, a.ID, a.Name, a.WorkDir))
}

func enum(desc string, values []string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}

// ReportFileResult answers get_report_file: where the file went (ADR-021 §6)
// and what it is.
type ReportFileResult struct {
	save.Saved
	engine.FileInfo
}

// GetReportFile resolves the work directory (argument, else _meta), judges
// the final path, and streams the attachment into it. The CLI's file command
// calls it too, so both faces judge and write the same way.
func (s *Server) GetReportFile(ctx context.Context, id, name, workDirArg string) (*ReportFileResult, error) {
	dir, err := s.WorkDirs.Resolve(ctx, workDirArg)
	if err != nil {
		return nil, err
	}
	// Find the attachment first: the saved name is built from the object's
	// resolved internal id, whichever id form the caller passed.
	h, err := s.Eng.FindFile(ctx, id, name)
	if err != nil {
		return nil, err
	}
	file := save.FileName(h.Of.ID, h.File.Name)
	target := filepath.Join(dir, file)
	if reason, why := s.WorkDirs.LocalPath(target, target); why != "" {
		return nil, mcptool.NewError(workdir.CodeDenied, why).WithDetails(map[string]any{"path": target, "reason": reason})
	}
	var info *engine.FileInfo
	saved, err := save.Save(dir, file, func(w io.Writer) error {
		var ferr error
		info, ferr = s.Eng.FetchFile(ctx, h, w)
		return ferr
	})
	if err != nil {
		return nil, err
	}
	return &ReportFileResult{Saved: saved, FileInfo: *info}, nil
}
