# Starter policy

Review this policy before any gateway enforces it. Nothing in this directory installs a gateway.

The bundle knows only these four capabilities:

| Capability | Meaning in this policy |
| --- | --- |
| `shell` | Spawn a shell or another child process. |
| `network` | Open an outbound network connection. |
| `secret_read` | Read environment variables or secret files. |
| `filesystem_write` | Write to the filesystem. |

`data.preflight.allow` is false unless `input.action` is one of those four and `allow.json` lists that action for `input.server`. Any other action is denied.

`allow.json` ships empty, so every action is denied until a server id is added. An entry allows only the actions named for that server:

```json
{
  "ledger-mcp": ["network"]
}
```

That entry allows `network` for `ledger-mcp`. `shell`, `secret_read`, and `filesystem_write` stay denied. A server id that is absent is denied for all four.

The decision input is:

```json
{"server": "ledger-mcp", "action": "network"}
```

The query is `data.preflight.allow`.

The repository evaluates this bundle with `go test ./internal/policy/`. The `opa` CLI is not required.
