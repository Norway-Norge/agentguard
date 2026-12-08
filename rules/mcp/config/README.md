# Offline MCP config policy

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

The data behind offline MCP analysis: which JSON keys hold servers, which launchers and
flags imply code execution, which environment names are sensitive, and which command
fragments are dangerous even before execution.

## Contents

| File | Purpose |
| --- | --- |
| `deterministic.yaml` | `server_keys`, `shell_launchers`, `shell_flags`, `dynamic_eval_flags`, `network_commands`, `package_runners`, `trusted_mcp_packages`, `sensitive_env_names`, `dangerous_fragments`, and a `max_bytes` input cap |

## Notes

- The policy is data: adding a launcher or a sensitive variable name is a rule change with a
  version bump, not a code edit.
- `trusted_mcp_packages` only suppresses the "unknown package" signal; it never suppresses a
  command fragment or an encoded payload.
- `max_bytes` bounds input so a huge configuration cannot turn into a denial of service.
