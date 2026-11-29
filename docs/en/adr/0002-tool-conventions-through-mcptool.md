# ADR-0002: Take the tool conventions from nlink-jp/mcptool

| Item | Value |
|-------|-----|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | opencti-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and servers stop copying them). Issue nlink-jp/opencti-lookup#2 |

## Context

ADR-0001 moved the protocol layer onto nlink-jp/mcp. The conventions above it were still copied into this repository:
- the shell in `internal/mcp/server.go` (`handle`, `callTool`, `toolText`, `toolRawText`, `toolError`) and `structuredError`
- `decodeArgs`, `argNames`, `argError`
- the plumbing that carried `_meta` through the ctx (`metaKey`, `requestMeta`), and direct calls to pathguard's `workdir`
- the serving hook (`notifyContext`) and `(*Server).Serve`
- the three probes and the client-over-pipe tests

opencti-lookup is a lookup with structured errors (`{code, message[, details]}`); only `get_report_file` writes a file, into the work directory. The migration policy's §2.4 names this repository.

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, through v0.1.5). The items that apply here:

1. **Registering the tools (policy §2.1)**:
   - The seven tools that take arguments are registered with `mcptool.Add`, each with its own argument struct (the anonymous structs of before, named).
   - `server_status` and `get_usage` are registered with `AddNoArgs`. Their schemas have an empty `properties: {}`, which stays.
   - The schemas and the structs had the same set of names (registration checks it).
   - `(*Server).Serve` becomes `(*Server).Build`, which returns a `*mcptool.Server`.
2. **Handlers and errors (policy §2.2)**: argument errors move from today's `invalid_argument` to mcptool's two codes (the user's decision, 2026-11-28).

| Failure | Code today | Code from now | details |
|---|---|---|---|
| A required argument (`values`, `query`, `id`, `name`) left out, or `null` | `invalid_argument` | `missing_argument` (mcptool) | `argument: <name>` |
| An argument the engine refuses (a value that is no indicator, an unknown type or relationship, a `limit` or `days` out of range, a `cursor` this tool did not issue, ...) | `invalid_argument` | `invalid_arguments` | `argument: <name>` |
| An unknown name, a wrong type | `invalid_argument` | `invalid_arguments` (mcptool) | `argument: <name>` |
| A work-directory refusal | `work_dir_*` | unchanged (details too) | as pathguard gives them |
| Other failures | `not_found`, `not_configured`, `auth_failed`, ... | unchanged | — |
| The result cannot be encoded, an unclassified error | `internal_error` | `internal_error` (mcptool) | — |

   - Messages stay as they are, the engine's checks' included. A call without a required argument is refused by mcptool, so its message is mcptool's `missing required argument "…"`. A result that cannot be encoded is worded mcptool's `the result could not be encoded` instead of `encode result: …`.
   - The engine puts the name of the argument it refused in `engine.Error.Arg` (19 sites). The handler only turns that into `invalid_arguments` and `details.argument`, and copies no check. The engine's codes stay, so the CLI's codes and exit codes do not change.
   - `get_usage` still returns the manual as plain text (`mcptool.Text`).
3. **The work directory (policy §2.4)**: `get_report_file`'s work directory comes from `mcptool/workdir`'s `Resolve(ctx, a.WorkDir)` (the `work_dir` argument, else `_meta`'s `jp.nlink/work_dir`). `workdir.New(pgwd.Options{Protected, RequiredHint})` takes today's protected places and sentence as they are, so the refusals' codes, messages and details do not change. mcptool v0.1.5 is required, so a call that names `work_dir` only in `_meta` is not refused as `missing_argument`. The CLI's `file --out` tells a refusal by `*mcptool.Error`.
4. **The response ceiling**: the 128 KB ceiling measures the form sent (one line, HTML characters kept, as mcptool writes a value), escaped once more as it travels inside the JSON-RPC response (`onLine`); it measured the indented text before. How a result is cut (`trimTail`) and the string budget (`capStrings`) do not change. The very text measured is returned with `mcptool.Text`.
5. **Serving (policy §2.3)**: `runMCP` builds the server with `(*Server).Build` and runs it with `serve.Run`. `notifyContext` goes. The signal test uses the `serve.NotifyContext` hook. mcptool's default options (`Workers` 1, `QueueDepth` 256, a log of Warn and above to stderr) are the values used until now (ADR-0001 decision 2). A cancellation stops the engine and the download through the call's ctx, as before (ADR-0001 decision 5).
6. **Tests (policy §5)**:
   - The tool tests sit on `tooltest`. The tests written as request lines stay, on a shim (`serveOverClient`) that turns each line into a call on a `tooltest` client.
   - One `tooltest.ProbeMatrix`, and one `tooltest.SchemaContract` with `get_report_file` as the tool that returns a path.
   - The engine's tests pin the argument name of all 19 refusals. Every failure code has a test at the MCP level, with messages compared whole (a work-directory refusal against pathguard's own error under the same options; a link already standing at the saved name against pathguard's judgement of that path). Error text is also compared as sent, with `<`, `>` and `&` kept and `code` first. Only the encode-failure wording goes untested: the engine's types cannot fail to encode, so it is unreachable.
   - Before and after are compared with `mcpsnap` (before: a build of v0.2.0, with the credentials unset; every call it sends is refused while the arguments are read, so nothing reaches OpenCTI).
7. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (it takes `work_dir`, so the floor is v0.1.5; ADR-031 §3). `github.com/nlink-jp/mcp` becomes v0.4.0 (mcptool requires it).
8. **Version**: a minor bump (v0.3.0).

## What changes outside (from mcptool's detailed design §5.1)

- A value's JSON is one line (no more indentation). The values are the same.
- `<`, `>` and `&` arrive as they are, not as `\u003c`, `\u003e`, `\u0026`. The values are the same. Concretely:
  - result values: the names, descriptions, patterns, references, file names and other text whoever fed the instance wrote; `get_report_file`'s `work_dir` and `abs_path` (the caller's directory).
  - error texts: the instance's error bodies; the checks' messages that quote the caller's value, type or id; mcptool's `unknown argument "…"`, which quotes the caller's name; the work-directory refusals, which quote the caller's `work_dir`, and their details (`work_dir`, `resolved`, `path`); `internal_error` texts (Go error strings).
- An error object's keys come in the order `code`, `message`, `details` instead of `code`, `details`, `message`.
- The ceiling measures the form sent, so where a result is cut moves.
- Argument errors take the codes in the table above, with the name in `details.argument`. An unknown name or a wrong type reads `unknown argument "…"` or `argument "…" must be …`.
- In a call with several errors, the one reported first may change (unknown, then required, then type).
- The recovery table in the manual (`usage.md`) is rewritten with the codes above.

These changes go in one commit. Each comes from replacing the shell with mcptool, and none can be had apart from the others.

## Defects found

- An argument error came back as `invalid_argument`, which does not say which argument (item 2 above).
- The MCP server's diagnostics (a stdin that cannot be read, a malformed request) went to the process's stderr, not to the one the `mcp` subcommand was given (the defect vpn-lookup fixed in v0.2.0). They come in through `Server.Log` and go to the subcommand's stderr (the `fix(mcp)` commit).

## Consequences

- `internal/mcp` keeps only the tools, the schemas, the response budget (`capStrings`, `trimTail`) and `get_report_file`'s write.
- A defect in the conventions is fixed once in mcptool and arrives here when the floor is raised.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Let the handler run the engine's checks before the engine | Two copies of one check; fixing one leaves the CLI and MCP apart. An engine error that carries the argument's name is enough |

## References

- Organization ADR-031, ADR-030, ADR-022, ADR-021 §2 and §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md` (§2.4), `docs/en/design.md` §5.1
- ADR-0001
- Issue nlink-jp/opencti-lookup#2
