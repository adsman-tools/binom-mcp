# Binom MCP in terminal clients

First [install from local source](../QUICKSTART.md#install-from-local-source) and [bind one tracker profile](../QUICKSTART.md#connect-one-tracker). Use the server launcher from that virtual environment. All examples use the same profile as the CLI.

Replace the Windows paths below. On Linux or macOS use `/absolute/path/to/.venv/bin/binom-mcp-custom` and `/absolute/path/to/private-binom/profile.json`. For a client running in WSL, use the launcher and profile on the Linux side. Keep each path as a single field or array item, including paths with spaces.

## Codex CLI and Desktop

Add this table to your Codex `config.toml`. Run `codex mcp list` to check the registration, or inspect the server in Codex Desktop. [Codex MCP documentation](https://developers.openai.com/codex/mcp/).

```toml
[mcp_servers.binom-mcp-custom]
command = "C:/path/to/.venv/Scripts/binom-mcp-custom.exe"
args = ["--profile", "C:/path/to/private-binom/profile.json", "--expected-version", "0.5.4"]
```

## Claude Code

For a new project `.mcp.json`, copy the full example below. In an existing file, add only the `binom-mcp-custom` entry inside the `mcpServers` object. Open the project, approve this entry if prompted, and use `/mcp` or `claude mcp list` to check the connection. [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp).

```json
{
  "mcpServers": {
    "binom-mcp-custom": {
      "type": "stdio",
      "command": "C:/path/to/.venv/Scripts/binom-mcp-custom.exe",
      "args": [
        "--profile",
        "C:/path/to/private-binom/profile.json",
        "--expected-version",
        "0.5.4"
      ]
    }
  }
}
```

## DeepSeek Harness

Save this as `binom.patch.yml` in the project. The official `dsh-mcp-client` entry starts the launcher over stdio. [Harness profile configuration](https://deepseek-harness.github.io/deepseek-harness/en/reference/) · [Official MCP client](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-client/README.md).

```yaml
- insert:
    - id: mcp-binom
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: binom-mcp-custom
        transport: stdio
        command: 'C:/path/to/.venv/Scripts/binom-mcp-custom.exe'
        args: ['--profile', 'C:/path/to/private-binom/profile.json', '--expected-version', '0.5.4']
```

From that project, run the headless CLI with the patch.

```sh
dsh --profile headless --patch ./binom.patch.yml "Call binom_connection_status."
```

In DeepSeek Harness Desktop, open **Settings → MCP**. Add a server named `binom-mcp-custom`, choose **stdio**, and enter the same executable and list of arguments. Enable the entry. [DeepSeek MCP manager](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-manager/README.md).

## OpenCode

Copy the full example for your version when creating `opencode.json`. In an existing file, add only the `binom-mcp-custom` entry under `mcp` on v1 or `mcp.servers` on v2. Run `opencode mcp list` from the project. The executable and arguments are items in the same `command` array. [OpenCode MCP documentation](https://opencode.ai/docs/mcp-servers/).

OpenCode v1 uses `mcp.<name>`. [OpenCode configuration migration](https://opencode.ai/docs/migrate-v1#mcp).

```json
{
  "mcp": {
    "binom-mcp-custom": {
      "type": "local",
      "command": [
        "C:/path/to/.venv/Scripts/binom-mcp-custom.exe",
        "--profile",
        "C:/path/to/private-binom/profile.json",
        "--expected-version",
        "0.5.4"
      ]
    }
  }
}
```

If `opencode mcp list` times out on a cold start in v1, set `"timeout": 90000` in the server entry and check again.

OpenCode v2 uses `mcp.servers.<name>`.

```json
{
  "mcp": {
    "servers": {
      "binom-mcp-custom": {
        "type": "local",
        "command": [
          "C:/path/to/.venv/Scripts/binom-mcp-custom.exe",
          "--profile",
          "C:/path/to/private-binom/profile.json",
          "--expected-version",
          "0.5.4"
        ]
      }
    }
  }
}
```

## Verify the connection

With `binom-mcp-custom` connected, call `binom_connection_status` and check that the version is `0.5.4` and `binding_state` is `bound`. Then call `binom_read_collected_report` with the `collection_id` from the [first CLI report](../QUICKSTART.md#first-campaign-report). Compare the coverage, clicks and Cost with the CLI output. Both tool calls read local data without contacting the tracker.
