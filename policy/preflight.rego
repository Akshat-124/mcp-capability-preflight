package preflight

import rego.v1

# allow is false unless input.action is one of the four capabilities
# and allow.json lists that action for input.server.
default allow := false

allow if {
	input.action in {"shell", "network", "secret_read", "filesystem_write"}
	actions := object.get(data.allow, input.server, [])
	is_array(actions)
	input.action in actions
}
