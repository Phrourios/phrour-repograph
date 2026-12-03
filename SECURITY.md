# Security policy

PhrourRepograph indexes source code and prints what a change reaches. It never executes the code it
reads. Please report problems privately.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes - the current release line |
| default branch | yes - fixes land here first |

Fixes ship in the next release. Pre-release builds carry no security commitment.

## Report a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue or discussion.

If you cannot use GitHub, email security@phrourios.com with "PhrourRepograph security" in the
subject. Phrourios Security, the project's steward, handles these reports.

Include the affected component and commit or version, reproduction steps, and the expected
impact.

## What happens next

- Acknowledge the report: 3 business days.
- First assessment and severity: 10 business days.
- Fix or mitigation: 90 days.
- Public advisory: after a fix ships.

Reporters are credited unless they ask not to be.

## Scope

In scope: all code in this repository and its analysis path.

- A crafted file that makes an indexer crash, hang or read outside the target repository.
- A secret-like file that is read, stored or printed when it should have been skipped.
- A graph answer that overstates reachability or hides a limitation, so a reader trusts it more
  than the data supports.
- An MCP server that writes anything other than JSON-RPC to stdout, or accepts a message that
  makes it execute code.
- A path traversal through a repo-relative path in `analyze_change` or `select_tests`.
- Opening a database file written by anything other than this tool (injected triggers, views or
  unknown tables) in a way that runs code, escalates writes, or bypasses `query_only` mode.
- A secret-like file that slips past the name filter (`_secret_like`) and gets read, hashed or
  printed - the filter failing open counts as often as it failing closed.
- MCP-era confusion the server causes: answering a `2026-07-28` request with legacy semantics,
  or reporting a wrong `supportedVersions` list in `server/discover`, so a client trusts the
  wrong protocol.

Out of scope: an impacted node a reviewer judges irrelevant; a dependency the static graph could
not see (use the issue tracker); a repository you are not authorized to index.

## Handling

The graph stores file paths, symbol names and hashes. It does not store file contents, and it
skips `.env` files and private key names before reading them. A report that shows either rule is
broken is treated as a security report.

## Safe harbor

Good-faith research on this repository and on your own checkouts is welcome. Do not test against
third-party systems without written permission. Do not attach a real private key or a real
`.env` file to a report; reproduce with a synthetic one.
