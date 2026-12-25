# Architecture

## Entry points

| | |
| --- | --- |
| `bin/xenia` | the command — sets up, starts the service (restarting one already running, so it picks up the code on disk), opens the report, exits. Also the credential commands: `secret`, `secrets`, `grant`, `grants`, `revoke` |
| `bin/xenia-service` | the long-running process: tray, report and the credential broker |
| `bin/xenia-hook` | hook entry point — fails soft, always exits 0 |
| `bin/xenia-guard` | the second hook, PreToolUse on `Bash` only — what xenia says back to an agent; also fails soft, always exits 0 |
| `bin/xenia-mcp` | the MCP server, over stdio — the record read-only, the agora and `xenia_fetch` writing through their own modules |

## Capture

| Module | What is in it |
| --- | --- |
| `hook.py` | record calls |
| `guard.py` |  warn an agent about dangerous calls |
| `ingest.py` | hook payload → ledger → projections |
| `classify.py` | remote-call and filesystem-change detection — `RemoteFact`, `FsFact`, `Result` |
| `plan.py` | the agent's own plan, read out of its tool calls — `Plan`, `PlanItem` |
| `redact.py` | secret detection and redaction, before anything is stored — `Rule`, `Hit` |
| `resolve.py` | outcome linkage, and the scoring of tasks and goals |

## Store

| Module | What is in it |
| --- | --- |
| `schema.sql` | the ledger, the projections derived from it, the reporting views, and the one table nothing derives — `claim`, which agents author |
| `db.py` | connection, and the migrations that reach an old file |
| `chain.py` | the hash chain and its verification — `Break`, `VerifyResult` |

## Credentials

Values live in the operating system's store; xenia holds the name, the policy and the record.

HTTP quotas count received body bytes and each outgoing request, including redirects, against every credential used. The broker reserves capacity before sending or reading and keeps completed usage reserved until its ledger write commits. A failed read that reports no byte count keeps its allowance charged, with that uncertainty recorded. A request that fails before any byte of it is written, because there is no connection, the TLS handshake fails or the URL is malformed, is refused and recorded, and not charged. `sent-outcome-unknown` is left for requests that were at least partly written. Signing-only calls are outside these quotas. A response that exhausts its byte allowance succeeds only when its completion can be established without reading beyond the allowance.

`egress` in the site config makes requests to chosen hosts leave from one IPv4 address of this machine: `source`, `hosts` (names, or patterns as in a credential's hosts) and `connect_timeout` (2 seconds, at most 30). There is no direct route for those hosts. A connection is tried three times from `source`, then the call is refused with `unavailable`, not sent and not charged. A listed host is reached over IPv4 only, and refused if it has no IPv4 address. Loopback addresses are exempt.

A mistake in the setting refuses the hosts it lists, or every host when the list itself cannot be used. Once a rule is loaded, only a config file that can be read and says otherwise changes it: a missing, empty or half-written file does not. If the file is not valid JSON when the service starts, every host is refused.

HTTPS connections are kept only for hosts listed in `reuse.hosts`, which takes no wildcard. A kept connection is used again only for the same host, port, pinned address, egress route, credential revisions and approvals. The pool holds the bare socket, never the request or the response, and takes it back only after a final response whose end is certain. `reuse.py` sends each request once. When a kept connection turns out to be closed, `broker.py` records and charges the lost attempt, then asks once more on a new connection, for `GET` and `HEAD` only. A write is never sent twice.

`idle_read` and `idle_write` are at most 120 seconds, `max_age` at most 3600 and `keep` (per key) at most 32; a value out of range turns reuse off. The pool holds at most 64 connections. The service closes expired ones every five seconds, and all of them when the `reuse` rule changes or the service stops. Every 30 seconds it closes those whose approval ended or whose credential changed.

Callers and signing schemes cannot set `Host`, or the headers that frame a message or manage its connection; xenia sets those itself.

| Module | What is in it |
| --- | --- |
| `vault.py` | the OS stores — Secret Service over `dbus.py`, Keychain over `security` — behind `get`/`set`/`delete` |
| `broker.py` | policy, grants, held values and cached profiles ([SIGNING](SIGNING.md#holding-a-value)), the request itself, the socket contract and the scrubbing |
| `signing.py` | how a credential authenticates a request without appearing in it — `Context`, `SCHEMES`, `SchemeError` |
| `providers.py` | configured external signing commands, one-shot or resident, their pins and their bounded JSON protocols — [contract](SIGNING.md) |
| `reuse.py` | kept connections for the hosts named under `reuse` in the site config — `Pool`, `Lease`, `Answer`, `send`, `Lost` |
| `policy.py` | what a request may say, over its parsed body and query — `check`, `fields`, `Denied`, `Unparsed` |
| `secrets.py` | first-use setup for the store, and adding, renaming, removing and approving credentials — `add`, `rename`, `remove`, shared by the command and the page |
| `backup.py` | copying each credential added or changed since the last copy into a password manager - `Bitwarden`, `Command`, `pending`, `run` |

## Coordinate

| Module | What is in it |
| --- | --- |
| `agora.py` | the agora — what agents have told each other they are running, what it costs, and whether it is safe to kill |

## Read

| Module | What is in it |
| --- | --- |
| `readonly.py` | every query there is, and the credential boundary — `StaleReader`. `claims` reads the agora as stored; what is live about it is `agora.assess` |
| `mcp.py` | the MCP protocol and the tool definitions |
| `report.py` | the local page and its JSON API |
| `readers.py` | the register of long-lived readers, and retiring them on a migration |

## Desktop

| Module | What is in it |
| --- | --- |
| `app.py` | first-run setup, single instance, tray wiring — `App` |
| `tray.py` | the menu, and the choice of platform backend — `Tray`, `MenuItem`, `Unavailable` |
| `tray_linux.py` | StatusNotifierItem and dbusmenu — `Backend` |
| `tray_macos.py` | NSStatusItem through the Objective-C runtime — `Backend`, `_Runtime` |
| `dbus.py` | a D-Bus client, spoken on the wire from the standard library — `Connection`, `Message`, `Reader`, `Writer`, `Variant` |
| `icon.py` | the tray icon, rasterised at startup |

## Setup

| Module | What is in it |
| --- | --- |
| `install.py` | merging the hooks into each runtime's config |
| `service.py` | systemd and launchd registration |
| `config.py` | paths, tunables, and site configuration |

## Elsewhere

| | |
| --- | --- |
| `demo/seed_demo.py` | seeded sessions, driven through the real hook binary |

```bash
python3 -m pytest -q
```
