# mcp-capability-preflight

Read-only static preflight for one MCP server tree. It reports what the code can reach, and it points at a starter OPA policy. v0 is one Go module: `github.com/Akshat-124/mcp-capability-preflight`.

The scanner walks a local directory with the Go standard library. It does not execute the target, install its packages, fetch dependencies, or read live secrets.

A finding means the code can perform that action. It is not a verdict that the server is malicious, and it is not a verdict that the server is safe.

## Capabilities

The scanner records only these four.

| Capability | Meaning |
| --- | --- |
| `shell` | The code can spawn a shell or another child process. |
| `network` | The code can open an outbound network connection. |
| `secret_read` | The code can read environment variables or secret files. |
| `filesystem_write` | The code can write to the filesystem. |

No other capability is emitted. A language this scanner does not claim to read is not a clean result. Later issues name the languages in scope.

## Confidence

| Label | Meaning |
| --- | --- |
| `observed` | A direct call or API use. The finding includes the file and the line. |
| `inferred` | A heuristic, such as a wrapper, a string command, or a dynamic call. The finding includes the file, the line, and why it is not `observed`. |
| `not_reviewed` | The file or the remainder of the tree was skipped because a limit was hit. The scanner does not invent a capability for a skipped file. |

`not_reviewed` is a skip record. It is not a finding capability.

## Limits

These are the v0 defaults. Flags come later. The report prints the values that were applied.

| Limit | Default |
| --- | --- |
| Files visited | 1000 |
| Bytes read from one file | 512 KiB (524288 bytes) |
| Binary check | A file is binary when a NUL byte appears in the first 8192 bytes. |

Walk rules:

- Visit regular files only.
- Do not follow a symlink that resolves outside the scan root.
- Do not special-case dependency directories. If they exhaust the file cap, the report says the remainder was not reviewed.
- A file larger than 512 KiB is not read. Record that path as `not_reviewed` with reason `byte_limit`.
- A binary file is not scanned as source. Record that path as `not_reviewed` with reason `binary`.
- When the next file would pass 1000 visited files, stop. Do not invent paths for files that were never opened. Record one skip with reason `file_limit` and print `1000` as the limit that stopped the walk.

## Non-goals

This project does not do any of the following:

- penetration testing
- exploit development
- fixing the scanned code
- installing a gateway
- a legal or compliance sign-off
- a claim that a server is free of malware

## Policy

Findings are evidence for the person who approves a server. The starter policy is in `policy/`. It denies `shell`, `network`, `secret_read`, and `filesystem_write` unless that action is listed for the server in `policy/allow.json`. The list ships empty, so every action is denied until a server id is added. The buyer reviews that policy before any gateway enforces it.

`go test ./internal/policy/` evaluates the bundle. The `opa` CLI is not required.

## Markdown report

`Render` in `internal/report` writes the buyer Markdown from an organisation report. The sections are, in order:

1. Executive summary. Capability counts and the two combination counts.
2. Findings. For each server: capability, confidence, file, line, and evidence.
3. Org graph. Servers grouped by capability set, then the `secret_read+network` list and the `shell+network` list.
4. Policy. One paragraph that points at `policy/` and says the buyer reviews that policy before enforcement.
5. Limits. The values used, and each `not_reviewed` path with its reason.

An empty findings list prints: "No findings were recorded for the reviewed files." That is not a pass. The limits section still prints. The report does not say a server is safe or malicious.

## Detectors

v0 reads source in these languages only:

- Go (`.go`)
- Python (`.py`)
- JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`)
- TypeScript (`.ts`, `.tsx`)
- shell (`.sh`, `.bash`)

Any other programming language is not scanned. The walk records that file as `not_reviewed` with reason `unsupported`. An empty findings list does not mean that file is clean.

Data files such as `.md`, `.json`, and `.txt` are not a language scan.

A finding is `observed` when the line calls a known process, network, environment, or file-write API. It is `inferred` when the line only shows a wrapper, a shell string, or a dynamic call. The evidence says why it is not `observed`. The check is line-oriented. It does not parse the file, and it does not read the machine's environment or secret files.

## Scan

One directory is one server. From the repository root, with no toolchain beyond Go:

```
go run ./cmd/preflight scan <path>
```

The command writes `server.json` and `report.md` in `./out`. `server.json` is the server report. `report.md` is the Markdown report. Pass `-out <dir>` to write somewhere else.

Exit `0` when the scan finishes, including when findings exist. A finding does not fail the command. Exit non-zero when `<path>` is missing, unreadable, or not a directory.

The command prints the limits it applied and the `not_reviewed` count. It does not execute the tree and does not install its dependencies.

```
go run ./cmd/preflight scan testdata
```

## Workspace

From the repository root:

```
go run ./cmd/preflight
```

Open http://127.0.0.1:8787 and create an account. The page starts on the sample report in `testdata/example-report.json`. Enter one directory and scan it. The page then shows that scan. One directory is one server. The scan does not execute the tree and does not install its dependencies. A missing or unreadable path stays on the sample and shows the error. Accounts are stored in `data/preflight.db` on this machine. The listener binds to `127.0.0.1`. Pass `-secure-cookie` only when the process is behind HTTPS.
