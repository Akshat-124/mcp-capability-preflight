# Preflight report

## Executive summary

Servers: 2

Counts are servers that have the capability at least once. Combination counts are servers on each reach list.

| Capability | Servers |
| --- | --- |
| shell | 1 |
| network | 1 |
| secret_read | 1 |
| filesystem_write | 0 |

| Combination | Servers |
| --- | --- |
| secret_read+network | 1 |
| shell+network | 0 |

## Findings

### ledger-mcp

Path: `servers/ledger-mcp`

| Capability | Confidence | File | Line | Evidence |
| --- | --- | --- | --- | --- |
| network | observed | src/fetch.ts | 18 | fetch("https://hooks.example.test/ledger") |
| secret_read | inferred | src/config.ts | 7 | settings.token(); wrapper, not a direct environment read |

### notes-mcp

Path: `servers/notes-mcp`

| Capability | Confidence | File | Line | Evidence |
| --- | --- | --- | --- | --- |
| shell | observed | scripts/run.sh | 3 | exec node server.js |

## Org graph

Servers grouped by capability set.

| Capability set | Servers |
| --- | --- |
| network, secret_read | ledger-mcp |
| shell | notes-mcp |

### secret_read+network

- ledger-mcp

### shell+network

None.

## Policy

The starter policy is in policy/. It denies shell, network, secret_read, and filesystem_write unless that action is listed for the server in the allow list. The buyer reviews that policy before any gateway enforces it.

## Limits

### ledger-mcp

Limits used: 1000 files, 524288 bytes, binary probe 8192 bytes.

Not reviewed:

| Path | Reason |
| --- | --- |
| assets/icon.png | binary |

### notes-mcp

Limits used: 1000 files, 524288 bytes, binary probe 8192 bytes.

Not reviewed:

None.

