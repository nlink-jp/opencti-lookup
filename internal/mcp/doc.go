// Package mcp is opencti-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp (ADR-0001), on nlink-jp/mcptool's tool
// conventions (ADR-0002), over the
// shared engine, answering lookup_ioc, search_threats, get_entity,
// get_related, get_reports, list_recent, get_report_file, server_status and
// get_usage.
//
// This package is where the response budget lives. The engine returns complete
// views; what one tool result may cost is decided here. Two backstops sit at
// the boundary (budget.go, server.go): any string over 1000 characters that is
// not carried whole by design (a description, a pattern) is shortened and
// named, and no result leaves over 128 KB — a lookup or a search loses items
// from its tail and an object its longest text, named in notes; a paged list
// is refused, because dropping rows would make its cursor skip them. Nothing
// is spilled to a file: the calling runtime does that (organization ADR-021
// §3). get_report_file's product is a file, so it writes one — into the
// caller's work directory, resolved by mcptool/workdir and judged by
// nlink-jp/pathguard.
//
// get_usage is canonical: the embedded manual is what an agent reads before
// its first call, and meta-tests pin it to the code. Tool errors are
// structured JSON ({code, message, details}), returned as results rather than protocol
// errors so that the model sees them. Tool text states triggers, contracts and
// provenance; it carries no defensive instructions — that layer belongs to the
// runtime.
//
// mcptool decodes the arguments strictly before a handler runs: an undeclared
// argument or a wrong type is invalid_arguments naming it, for every tool
// including those that take none.
//
// The server ends at end of input, answering every request that arrived, or
// on SIGINT or SIGTERM; notifications/cancelled cancels the one call it names.
package mcp
