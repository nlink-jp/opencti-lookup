package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/opencti-lookup/internal/opencti"
)

// Every refusal of an argument names it (Error.Arg), which the MCP tools
// put in details.argument: a wrong name sends the caller to fix the wrong
// argument.
func TestEveryRefusalNamesItsArgument(t *testing.T) {
	ctx := context.Background()
	many := make([]string, MaxLookupValues+1)
	for i := range many {
		many[i] = "192.0.2.10"
	}
	for _, c := range []struct {
		name string
		call func(e *Engine) error
		arg  string
	}{
		{"no values", func(e *Engine) error { _, err := e.LookupIOC(ctx, nil); return err }, "values"},
		{"too many values", func(e *Engine) error { _, err := e.LookupIOC(ctx, many); return err }, "values"},
		{"a value that is no indicator", func(e *Engine) error { _, err := e.LookupIOC(ctx, []string{"not an indicator at all"}); return err }, "values"},
		{"no query", func(e *Engine) error { _, err := e.SearchThreats(ctx, "", nil, 0); return err }, "query"},
		{"a long query", func(e *Engine) error { _, err := e.SearchThreats(ctx, strings.Repeat("q", 201), nil, 0); return err }, "query"},
		{"an unknown type", func(e *Engine) error { _, err := e.SearchThreats(ctx, "apt", []string{"Bogus"}, 0); return err }, "types"},
		{"a search limit", func(e *Engine) error { _, err := e.SearchThreats(ctx, "apt", nil, 100000); return err }, "limit"},
		{"no entity id", func(e *Engine) error { _, err := e.GetEntity(ctx, ""); return err }, "id"},
		{"no related id", func(e *Engine) error { _, err := e.GetRelated(ctx, RelatedQuery{}); return err }, "id"},
		{"a bad relationship type", func(e *Engine) error {
			_, err := e.GetRelated(ctx, RelatedQuery{ID: "x", RelationshipTypes: []string{"Not A Name"}})
			return err
		}, "relationship_types"},
		{"an unknown target type", func(e *Engine) error {
			_, err := e.GetRelated(ctx, RelatedQuery{ID: "x", TargetTypes: []string{"Bogus"}})
			return err
		}, "target_types"},
		{"a related cursor", func(e *Engine) error {
			_, err := e.GetRelated(ctx, RelatedQuery{ID: "x", Cursor: "garbage"})
			return err
		}, "cursor"},
		{"no reports id", func(e *Engine) error { _, err := e.GetReports(ctx, "", 0, ""); return err }, "id"},
		{"a reports cursor", func(e *Engine) error { _, err := e.GetReports(ctx, "x", 0, "garbage"); return err }, "cursor"},
		{"an unknown recent type", func(e *Engine) error { _, err := e.ListRecent(ctx, RecentQuery{Type: "bogus"}); return err }, "type"},
		{"an unknown date field", func(e *Engine) error { _, err := e.ListRecent(ctx, RecentQuery{Axis: "bogus"}); return err }, "date_field"},
		{"days out of range", func(e *Engine) error { _, err := e.ListRecent(ctx, RecentQuery{Days: 100000}); return err }, "days"},
		{"a recent cursor", func(e *Engine) error { _, err := e.ListRecent(ctx, RecentQuery{Cursor: "garbage"}); return err }, "cursor"},
		{"no file name", func(e *Engine) error { _, err := e.FindFile(ctx, "x", ""); return err }, "name"},
	} {
		e := newEngine(&fake{})
		err := c.call(e)
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != CodeInvalidArgument {
			t.Errorf("%s: %v, want an invalid_argument", c.name, err)
			continue
		}
		if ee.Arg != c.arg {
			t.Errorf("%s: Arg = %q, want %q (%v)", c.name, ee.Arg, c.arg, err)
		}
	}
}

// The refusals that need a cursor of the right shape, or an answer from the
// instance, name their argument too.
func TestTheDeeperRefusalsNameTheirArgument(t *testing.T) {
	ctx := context.Background()
	var ee *Error
	other := encodeCursor(cursor{After: "a", Seen: 1, Query: fingerprint("reports", "other")})
	if _, err := decodeCursor(other, fingerprint("reports", "is-1")); !errors.As(err, &ee) || ee.Arg != "cursor" {
		t.Errorf("a cursor from another list: %v", err)
	}
	future := encodeCursor(cursor{After: "a", Seen: 1, Query: fingerprint("recent", "report", "created_at", "7"),
		Until: time.Now().UTC().Add(time.Hour).Format(recentTimeLayout)})
	if _, err := newEngine(&fake{}).ListRecent(ctx, RecentQuery{Type: "report", Axis: "created_at", Days: 7, Cursor: future}); !errors.As(err, &ee) || ee.Arg != "cursor" || !strings.Contains(err.Error(), "not one this tool issued") {
		t.Errorf("a cursor closing its window in the future: %v", err)
	}
	f := &fake{replies: map[string]string{"Exists": existsReply},
		errs: map[string]error{"Related": &opencti.Error{Code: opencti.CodeQueryRejected, UpstreamCode: "UNSUPPORTED_ERROR", Message: "This API only support Stix core relationships"}}}
	if _, err := newEngine(f).GetRelated(ctx, RelatedQuery{ID: "is-1", RelationshipTypes: []string{"no-such"}}); !errors.As(err, &ee) || ee.Arg != "relationship_types" {
		t.Errorf("a relationship type the instance does not know: %v", err)
	}
}
