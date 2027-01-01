# mcp-capability-preflight

Read-only static preflight for MCP server source. Point it at one local directory. It reports what that code can reach, and it writes a report you can review before you approve the server.

v0 is one Go module: `github.com/Akshat-124/mcp-capability-preflight`. It needs Go 1.26 or newer.

A finding means the code can perform that action. The scanner does not approve the server, and it does not produce a malware verdict.

The walk uses the Go standard library. It does not execute the target, install its packages, fetch dependencies, read live secrets, or open a network connection.

## Run a scan

One directory is one server. From the repository root:

```
go run ./cmd/preflight scan <path>
```

Example, using the fixtures in this repo:

```
go run ./cmd/preflight scan testdata
```

The command writes two files in `./out`. Pass `-out <dir>` to choose another directory.

| File | Contents |
| --- | --- |
| `server.json` | The server report. It matches `schema/report.schema.json`. |
| `report.md` | The Markdown report: summary, findings, capability sets, policy note, and limits. |

Stdout prints the limits that were applied, the `not_reviewed` count, and the two output paths.

| Exit | When |
| --- | --- |
| 0 | The scan finished. Findings do not change this. |
| 1 | The path is missing, unreadable, or not a directory, or a report file could not be written. |
| 2 | The command line is wrong. |

The output directory is created only after the walk succeeds.

## Workspace

The same scan is available on a local page. From the repository root:

```
go run ./cmd/preflight
```

Open http://127.0.0.1:8787 and create an account. The password is at least 12 characters. The account is stored in `data/preflight.db` on this machine. This version has no password reset.

The page starts on the sample report in `testdata/example-report.json`. Enter one directory and scan it. The page then shows that scan. A missing or unreadable path stays on the sample and shows the error. The scan does not execute the tree.

The listener binds to `127.0.0.1`. Pass `-addr` to change the listen address. Pass `-secure-cookie` only when the process is behind HTTPS.

## Capabilities

The scanner records only these four.

| Capability | Meaning |
| --- | --- |
| `shell` | The code can spawn a shell or another child process. |
| `network` | The code can open an outbound network connection. |
| `secret_read` | The code can read environment variables or secret files. |
| `filesystem_write` | The code can write to the filesystem. |

No other capability is emitted.

Across servers, the summary names two combinations: `secret_read` with `network`, and `shell` with `network`.

## Confidence

| Label | Meaning |
| --- | --- |
| `observed` | A direct call or API use. The finding includes the file and the line. |
| `inferred` | A wrapper, a string command, or a dynamic call. The finding includes the file, the line, and why it is not `observed`. |
| `not_reviewed` | The file, or the remainder of the tree, was skipped. The scanner does not invent a capability for a skipped file. |

`not_reviewed` is a skip record. It is not a finding capability. On one line, `observed` wins over `inferred`. One finding is kept per capability per line.

## Languages

The check is line-oriented. It does not parse the file, and it does not read the machine's environment or secret files.

| Language | Extensions |
| --- | --- |
| Go | `.go` |
| Python | `.py` |
| JavaScript | `.js`, `.mjs`, `.cjs`, `.jsx` |
| TypeScript | `.ts`, `.tsx` |
| shell | `.sh`, `.bash` |

Other programming languages in the v0 skip list, such as Ruby, Java, Rust, and C, are `not_reviewed` with reason `unsupported`. Data files such as `.md`, `.json`, and `.txt` are not a language scan, and they are not reported as unsupported.

## Limits

The report prints the values that were applied. The defaults are:

| Limit | Default |
| --- | --- |
| Files visited | 1000 |
| Bytes read from one file | 512 KiB (524288 bytes) |
| Binary check | A file is binary when a NUL byte appears in the first 8192 bytes. |

Walk rules:

- Visit regular files only.
- Do not follow symlinks. A symlink is left unopened, including one whose target is outside the scan root.
- Do not special-case dependency directories. If they exhaust the file cap, the report says the remainder was not reviewed.
- A file larger than 512 KiB is not opened. That path is `not_reviewed` with reason `byte_limit`.
- A binary file is not scanned as source. That path is `not_reviewed` with reason `binary`.
- When the next file would pass 1000 visited files, stop. Record one skip with an empty path and reason `file_limit`.

## Markdown report

`report.md` has these sections, in order:

1. Executive summary. Capability counts and the two combination counts.
2. Findings. For each server: capability, confidence, file, line, and evidence.
3. Org graph. Servers grouped by capability set, then the two combination lists.
4. Policy. The buyer reviews `policy/` before any enforcement.
5. Limits. The values used, and each `not_reviewed` path with its reason.

An empty findings list prints: "No findings were recorded for the reviewed files." The limits section still prints. An empty list is not an approval.

## Policy

The starter policy is in `policy/`. It denies `shell`, `network`, `secret_read`, and `filesystem_write` unless `policy/allow.json` lists that action for that server. The file ships empty, so every action is denied until a server id is added. An allow entry names actions. It is not a blanket allow for the server.

Review that policy before any gateway enforces it. This repository does not install a gateway.

`go test ./internal/policy/` evaluates the bundle. The `opa` CLI is not required. See `policy/README.md`.

## What this project does not do

- penetration testing
- exploit development
- fixing the scanned code
- installing a gateway
- a legal or compliance sign-off
- a malware verdict

## Tests

From the repository root:

```
go test ./...
```
