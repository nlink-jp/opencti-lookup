# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-31

### Fixed

- Release archives no longer contain the absolute paths of the machine that built
  them (`go build -trimpath`), and `make verify-release` refuses an
  archive that does.
- Linux archives record `root:root` as the owner of every file. They named the
  account that built them.
- Built with Go 1.27.5, which `go.mod` now requires (it was 1.25.0). The
  published binaries were built with Go 1.27.4, whose standard library has
  GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052.

## [0.3.0] - 2026-11-29

### Changed

- **The MCP tools run on the organization's tool-conventions module,
  nlink-jp/mcptool** (ADR-0002, organization ADR-031): arguments are decoded
  before a tool runs, `get_report_file`'s work directory is resolved by
  `mcptool/workdir` (pathguard's judgement and `_meta`, as before), and the
  server is run by mcptool's `serve.Run`. What a client sees:
  - **Argument errors have mcptool's two codes**: a required argument left
    out (or `null`) is `missing_argument`; one the engine refuses (a value
    that is no indicator, an unknown type or relationship, a limit or day
    count out of range, a cursor this tool did not issue, ...), an unknown
    argument or a wrong type is `invalid_arguments` — in place of
    `invalid_argument`. `details.argument` names the argument; the messages
    are today's, except that a missing one is worded `missing required
    argument "…"` and an unknown or wrong-typed one `unknown argument "…"` /
    `argument "…" must be …`. The other codes, the work-directory refusals
    and their details stay. The CLI's codes and exit codes are unchanged.
  - Results are JSON on one line (no indentation), and `<`, `>` and `&` arrive
    unescaped: in result values (names, descriptions, patterns, references,
    file names and the other text whoever fed the instance wrote) and in
    error messages (the instance's error text, those that quote the caller's
    value, type, id or argument name, and the work-directory refusals, which
    quote the caller's `work_dir`, with their details, and the Go error text
    an `internal_error` carries). `get_report_file`'s `work_dir` and
    `abs_path` arrive the same way. The values are the same.
    An error object's keys now come as `code`, `message`, `details`.
  - The 128 KB ceiling measures the text as it is now sent (one line, HTML
    characters kept, escaped once more inside the response) instead of the
    indented text, so the point where a result is cut moves.
  - With several problems in one call, the first one reported may change
    (unknown → missing → type).

### Fixed

- The MCP server's diagnostics (a stdin that cannot be read, a malformed
  request) went to the process's stderr, not to the stderr the `mcp`
  subcommand was given. They go to the subcommand's stderr.

## [0.2.0] - 2026-11-28

### Added

- **The MCP server speaks both eras of the protocol** (ADR-0001): the
  2026-07-28 revision, whose clients probe with `server/discover`, as well as
  the earlier `initialize` handshake (2025-11-25, 2025-06-18, 2024-11-05). The
  protocol layer is now the organization's shared module nlink-jp/mcp
  (organization ADR-030); the tools, their arguments and their results are
  unchanged.

### Changed

- An unknown tool is now refused by the protocol (-32602) rather than returned
  as an `unknown_tool` tool result (with its hint to call `get_usage`); the code
    leaves the error vocabulary and usage.md.
- Protocol details now follow the module:
  - `tools/list`, `tools/call` and unknown methods before `initialize` are
    refused with -32602 (an unknown method was -32601);
  - `arguments` that is not an object is refused with -32602;
  - a request with `"id":null` gets -32600 (a `tools/call` with a null id was
    taken for a notification and not answered, and `initialize`, `ping` and
    `tools/list` were answered with a null id), and so does one without
    `"jsonrpc":"2.0"`;
  - a batch gets -32600 (it was a parse error); a parse error is answered
    "parse error" without the decoder's detail;
  - a line over 16 MiB gets -32600 and reading goes on (it ended the server
    with an error);
  - a panic in a tool is answered -32603 and the server goes on (it crashed);
  - up to 256 calls wait behind a running one; more are refused with -32603
    "server busy";
  - `notifications/cancelled` now cancels the call.
    A cancelled call stops its OpenCTI request; a cancelled `get_report_file`
    removes its temporary file and saves nothing (a test pins it).

  Requests piped in are still all answered before the server exits at end of
  input.
- `make package` runs `govulncheck ./...` first (`make vuln`) and stops on a
  finding, so a release cannot be built past one.
- `make vuln` — and so `make package` — scans every platform in `PLATFORMS`,
  with the environment `build-all` builds each with. It scanned the host's
  build alone, so an advisory in a Linux- or Windows-only package could not
  stop a release.

### Fixed

- An argument spelt in another case (`{"Values": ...}`) was accepted as the declared one; it is now refused by name, for every tool.
- SIGINT or SIGTERM ended the MCP server by killing the process; a signal now ends it through its context, so its cleanup runs.

## [0.1.2] — 2026-11-07

### Security

- A config file that is not valid TOML, or holds a value of the wrong type, is
  reported by line (and column) without quoting the text there. The TOML
  decoder quotes the token it cannot parse (up to 40 characters), so a token
  written without quotes reached stderr in full — and from there an MCP
  client's log.

## [0.1.1] — 2026-11-07

### Fixed

- A refused TLS certificate is explained by what is wrong with it. ca_file is
  offered only when the issuer is the whole problem; a certificate that names
  its host only in the legacy Common Name (no subjectAltName), names another
  host, has expired, is not yet valid (check the clock first) or is not issued
  for server use is reported as such, with what to ask the instance's operator
  for — ca_file cannot fix those. The presented certificate is examined before
  the error's type is trusted (on macOS the system verifier calls all of these
  "unknown authority" while no ca_file is set), so the real cause is named on
  the first attempt.

## [0.1.0] — 2026-11-06

### Added

- `ioc` / `lookup_ioc`: what the instance holds about IPv4/IPv6 addresses and
  CIDRs, domains, URLs, email addresses and MD5/SHA-1/SHA-256/SHA-512 hashes,
  up to 50 per call. Looked up through observables (every form a value may be
  stored in) and through indicators whose STIX pattern compares against the
  value exactly, so indicators with no observable are found. Sightings,
  false-positive sightings, containers and relationships with their totals;
  decayed and revoked indicators returned with their current and base scores.
  A miss after a cut candidate list is `inconclusive`, never "not found".
- `search` / `search_threats`: exact name, alias or ATT&CK technique id first,
  then ranked full-text search.
- `entity` / `get_entity`, `related` / `get_related`, `reports` /
  `get_reports`: one object in full, its relationships and its containers,
  paged with a cursor that counts what was handed out.
- `status` / `server_status`: the instance's version against the verified
  OpenCTI 6.7.4, what the key can do and see, how the connection is secured,
  and the config file read.
- Strict configuration (nlink-jp/toml): `--config`, search order including
  `~/Library/Application Support`, `ca_file`, `insecure_skip_verify`, plain
  http accepted with a warning, a warning for a config file that is not 0600.
- `recent` / `list_recent`: reports or indicators by ingestion, source or
  publication date within 1-365 days, refusing a date a type lacks.
- `file` / `get_report_file`: save one attachment into a work directory
  (`work_dir` argument or `_meta` `jp.nlink/work_dir`, judged by
  nlink-jp/pathguard, organization ADR-021/022), under a rebuilt name, through
  `os.Root`; `get_entity` lists an object's attachments.
- A local MCP server (`opencti-lookup mcp`) with the eight tools and `get_usage`.
- A development OpenCTI 6.7.4 stack on Podman (`make dev-up`) with fictional
  fixtures, and live tests against it (`make e2e`).
