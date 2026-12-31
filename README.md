# opencti-lookup

Read-only threat-intelligence lookups against your OpenCTI instance, as a CLI
and a local MCP server — so that an agent doing threat analysis can consult
what your instance holds alongside the external lookups (otx-lookup,
gti-lookup, cve-lookup and the rest of the cybersecurity series).

Given an IP, domain, URL, email address or file hash, it tells you which
observables and indicators the instance holds, whether they were sighted (and
whether a sighting was a false positive), which reports mention them, and what
they point at. Given a name, alias or ATT&CK id, it finds the threat actor,
malware, technique or report and walks its relationships.

It queries an instance you are entitled to read, with a key issued to you, so
no packet reaches the target under investigation. It never writes.

[日本語版 README](README.ja.md)

## Status

Phases 1 and 2 of the [RFP](docs/en/opencti-lookup-rfp.md) are implemented and
tested against OpenCTI 6.7.4. Versions are in [CHANGELOG.md](CHANGELOG.md).

## Requirements

- An OpenCTI instance — **verified against 6.7.4**; another version may reject
  queries (`server_status` says which version the instance runs) — its URL,
  and an API key.
- Go 1.27.5+ to build.

## Installation

```bash
brew install nlink-jp/tap/opencti-lookup   # macOS, Apple silicon
```

Or download the archive for your platform from the
[releases](https://github.com/nlink-jp/opencti-lookup/releases), or build from
source:

```bash
make build   # → dist/opencti-lookup
```

## Configuration

Copy [config.example.toml](config.example.toml) to
`~/.config/opencti-lookup/config.toml`, set `url` and `token`, and
`chmod 600` it. The file is looked for in `$XDG_CONFIG_HOME/opencti-lookup/`,
`~/.config/opencti-lookup/` and, on macOS, `~/Library/Application Support/opencti-lookup/`,
in that order; `--config <path>` names one explicitly.

| Setting | Environment | Meaning |
|---|---|---|
| `[opencti] url` | `OPENCTI_LOOKUP_URL` | Base URL of the instance (required) |
| `[opencti] token` | `OPENCTI_LOOKUP_TOKEN` | Your API key (required) |
| `[opencti] ca_file` | `OPENCTI_LOOKUP_CA_FILE` | PEM certificate to trust (self-signed or internal CA) |
| `[opencti] insecure_skip_verify` | `OPENCTI_LOOKUP_INSECURE_SKIP_VERIFY` | Skip TLS verification (see below) |
| `[opencti] timeout_seconds` | `OPENCTI_LOOKUP_TIMEOUT_SECONDS` | Per-request timeout, 1-600 (default 30) |
| `[query] default_limit` | — | Rows a list returns by default (25) |
| `[query] max_limit` | — | Most rows one call may ask for, 1-5000 (500) |

Unknown keys, empty values and out-of-range numbers are errors. A file that is
not valid TOML, or holds a value of the wrong type, is reported by line (and
column) without quoting the text there, since it may be the token written
without quotes. A config file readable by others draws a warning.

**Certificates.** For a self-signed or internal-CA certificate, point
`ca_file` at it first. `ca_file` fixes only an untrusted issuer: the
certificate must also name the host in a subjectAltName (`IP:…` for an IP
address, `DNS:…` for a name), be in date and be issued for server use. A certificate that names its host
only in the Common Name — what `openssl req` makes by default — is refused
whoever issued it; ask the instance's operator for one with a subjectAltName.
When none of that is possible, set `insecure_skip_verify = true` — anyone on the
network path can then read your token. The tool warns on every start, and
`status` reports it. Its error message says which of these applies.

**Plain http** is accepted, with the same kind of warning: the token travels
unencrypted on every request.

## Commands

```bash
opencti-lookup ioc 192.0.2.10 bad.example.com 491fc027…   # up to 50 values
opencti-lookup search "Fancy Bear"                         # exact name/alias/ATT&CK id, then full text
opencti-lookup search T1566 --type attack-pattern
opencti-lookup entity <id>
opencti-lookup related <id> --relationship uses --target-type Attack-Pattern
opencti-lookup reports <id>
opencti-lookup recent --days 7                             # reports newly ingested here
opencti-lookup recent --type indicator --by created --days 30
opencti-lookup file <id> fixture-report.pdf --out ~/cases/42   # save an attachment (name as entity lists it)
opencti-lookup status
```

`--json` prints JSON; flags may come before or after the arguments. Lists
print a `--cursor` line to continue.

`recent --by` chooses the date: `created_at` (default) is when this instance
ingested the object, `created` when its source made it, `published` a
report's publication date. `file` saves under `--out` (default the current
directory) as `opencti-lookup-<id>-<hash>-<safe name>` — the attachment's own
name is third-party text and none of its path is kept, and the hash keeps two
attachments apart — and refuses system locations,
credential directories and this tool's own config directory.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Answered — "not found" and an empty list are answers |
| 1 | The instance could not be asked, or not fully (`INCONCLUSIVE` in the output) |
| 2 | Invalid input, configuration, a refused key, a missing permission — and for `file`, nothing saved (the attachment is not there for this key) |

## Reading the answers

- **Empty means "nothing within what this key can see".** OpenCTI answers
  "not registered" and "not visible to this key" identically: an object
  marked TLP:RED is absent for a key without TLP:RED. `status` lists the
  markings your key can see.
- **No verdict is computed.** Scores, confidence and markings are the
  instance's own. `confidence` may be the ingesting user's default rather than
  the source's.
- **Indicators decay.** OpenCTI lowers an indicator's score over time, may
  move its `valid_until`, and revokes it when it expires. Revoked indicators
  are shown, with the current score beside the score they started from.
- **A value may be stored in another form.** An IPv6 address stored expanded,
  a domain in upper case: these are found and marked `equivalent`.
- **Text is third-party data.** Names, descriptions, patterns and file names
  were written by whoever fed the instance; the CLI makes control characters
  visible before printing them.

## MCP server

The server speaks both eras of the protocol: the 2026-07-28 revision (clients
that probe with `server/discover`) and the earlier `initialize` handshake
(2025-11-25, 2025-06-18, 2024-11-05). Requests piped in are all answered before
it exits at end of input.

```json
{
  "mcpServers": {
    "opencti-lookup": { "command": "/path/to/opencti-lookup", "args": ["mcp"] }
  }
}
```

Add `"--config", "/path/to/config.toml"` to `args` to give one client its own
configuration (for example a key with a narrower view).

Tools: `lookup_ioc`, `search_threats`, `get_entity`, `get_related`,
`get_reports`, `list_recent`, `get_report_file`, `server_status`, `get_usage`.
`get_report_file` writes into the caller's work directory — its `work_dir`
argument, or the request's `_meta` key `jp.nlink/work_dir` (organization
ADR-021) — and returns the path. Call `get_usage` first: it is the
full reference and the error-recovery table. Tool errors are structured JSON
(`{code, message, details}`) — an argument error is `invalid_arguments` (or
`missing_argument` for a required one left out), naming the argument in
`details.argument`, names matched exactly. Results are returned whole up to
128 KB, with long lists capped by `limit` and totals always reported; past
that a result is cut where the cut is clean (its last values, rows or
references, or its longest text) and `notes` say what was cut — a paged list
asks for a smaller `limit` instead. Spilling a large result to a file is the
client's job (gem-agent, lagent and Claude Code all do it), and the CLI's
`--json` always returns the whole answer.

## Development

The [Phase 0 record](docs/en/opencti-lookup-phase0.md) holds what OpenCTI 6.7.4
was measured to do. To run the live tests:

```bash
make dev-up                                  # OpenCTI 6.7.4 on Podman (about 5 GB of the VM)
dev/seed/push.sh                             # fictional fixtures
python3 -I dev/seed/readonly_user.py         # the read-only test user
python3 -I dev/seed/attach.py                # report attachments
make e2e                                     # live tests (tokens read from dev/.env)
make dev-down
```

MinIO's published images are gone; `make dev-minio` builds the release the
6.7.4 stack pinned from its official source.

## Documentation

- [RFP](docs/en/opencti-lookup-rfp.md) — the design record
- [Phase 0 measurements](docs/en/opencti-lookup-phase0.md)
- [AGENTS.md](AGENTS.md) — for contributors and coding agents

## License

MIT. OpenCTI is a product of Filigran; this tool is not affiliated with or
endorsed by Filigran.
