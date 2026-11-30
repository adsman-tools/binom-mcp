# Binom MCP in editors

First [install from local source](../QUICKSTART.md#install-from-local-source) and [connect one tracker](../QUICKSTART.md#connect-one-tracker). Use the virtual environment and bound profile on the machine where the editor or its agent runs. Keep credentials in the private credential file referenced by the profile.

The examples use Windows paths. Replace both absolute paths with yours. Keep the executable and each argument in its own JSON field or array item so paths with spaces work. On Linux or macOS, use these fields in the same server entry:

```json
{
  "command": "/path/to/Binom Tools/.venv/bin/binom-mcp-custom",
  "args": ["--profile", "/path/to/Binom Private/profile.json", "--expected-version", "0.5.4"]
}
```

For a new configuration file, copy the full JSON example for your client below. In an existing file, add only the `binom-mcp-custom` entry inside the `mcpServers` object.

## Antigravity

In the IDE agent panel, open **⋯ → MCP Servers → Manage MCP Servers → View raw config**. Use the `mcp_config.json` opened by the IDE. Current IDE documentation also lists `.agents/mcp_config.json` for workspace configuration. Use a separate config and profile when testing another Binom build.

```json
{
  "mcpServers": {
    "binom-mcp-custom": {
      "command": "C:/Example/Binom Tools/.venv/Scripts/binom-mcp-custom.exe",
      "args": ["--profile", "C:/Example/Binom Private/profile.json", "--expected-version", "0.5.4"]
    }
  }
}
```

[Antigravity IDE MCP documentation](https://antigravity.google/docs/mcp?tab=ide#antigravity-ide).

## Cursor

In a local Cursor workspace, use `.cursor/mcp.json` at the workspace root. Open Customize to check the server and enable it for the agent if needed.

```json
{
  "mcpServers": {
    "binom-mcp-custom": {
      "type": "stdio",
      "command": "C:/Example/Binom Tools/.venv/Scripts/binom-mcp-custom.exe",
      "args": ["--profile", "C:/Example/Binom Private/profile.json", "--expected-version", "0.5.4"]
    }
  }
}
```

[Cursor MCP documentation](https://cursor.com/docs/mcp#configuration-locations).

## GitHub Copilot in VS Code

Select a **Copilot** harness session, open **Chat: Open Customizations → MCP Servers → Add Server** and choose **Global → Copilot Global**. The file is `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json` by default. The same entry works in the workspace-root `.mcp.json` for a workspace configuration.

```json
{
  "mcpServers": {
    "binom-mcp-custom": {
      "type": "stdio",
      "command": "C:/Example/Binom Tools/.venv/Scripts/binom-mcp-custom.exe",
      "args": ["--profile", "C:/Example/Binom Private/profile.json", "--expected-version", "0.5.4"],
      "tools": ["*"]
    }
  }
}
```

VS Code's editor-managed connections use `.vscode/mcp.json` with a `servers` object. Use the portable file above for the native Copilot harness. [Copilot MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration#configure-mcp-for-copilot).

## Cline in VS Code

Open the Cline panel and choose **MCP Servers → Configure → Configure MCP Servers**. Use the settings file opened by Cline.

```json
{
  "mcpServers": {
    "binom-mcp-custom": {
      "command": "C:/Example/Binom Tools/.venv/Scripts/binom-mcp-custom.exe",
      "args": ["--profile", "C:/Example/Binom Private/profile.json", "--expected-version", "0.5.4"]
    }
  }
}
```

[Cline MCP documentation](https://github.com/cline/cline/blob/main/docs/mcp/mcp-overview.mdx#manual-config).

## Verify your connection

1. Open the client's tool list for `binom-mcp-custom`. Call `binom_connection_status` and check the installed version and the bound profile.
2. Take the `collection_id` from the [CLI campaign report](../QUICKSTART.md#first-campaign-report). Call `binom_read_collected_report` with that ID while using the same profile.
3. Compare `totals.clicks`, the decimal string `totals.cost`, and `coverage` with `binom-api read-report`. A completed collection reports `provider_requests: 0`.
