[Русский](README.md) · **English**

# ![Binom MCP + CLI by Adsman](docs/preview.png)

Binom v2 tracker management from a chat with an AI agent. MCP supports viewing and analyzing statistics, creating and editing campaigns, configuring paths and rotation rules, updating costs, and more. The CLI provides terminal access to the tracker. The MCP server and CLI run locally and connect directly to the Binom API over HTTPS.

[Set up with an agent](docs/QUICKSTART.md#set-up-with-an-agent) · [Install manually](docs/QUICKSTART.md#install-from-local-source)

## What you can do

**Example requests for your agent**

- **Analyze campaigns** - "Check the past week's traffic. How much did we spend, and how many leads and sales did we get? Where did we spend money without getting any sales?"
- **Analyze placements and creatives** - "Check the placements and creatives in this campaign. Show me spend, leads, and sales. Which placements or creatives should I pause based on my rules, and why?"
- **Create or edit a campaign** - "Create a Binom campaign with this traffic source, domain, and rotation. Give me the link" or "Rename this campaign."
- **Create or edit a path** - "Add a path to this campaign with this landing page and offer" or "Replace the landing page in this path."
- **Create or edit rotation rules (Rules)** - "Add rules for bots, VPNs, and proxies" or "Send traffic from these placements to another offer."
- **Change an offer split** - "Split traffic 50/50 between these two offers."
- **Create a report filter** - "Save a filter in Filters for placements that have spent more than my threshold with no sales. Apply it to the past week's stats."
- **Mark placements** - "Mark these placements in Binom. I've already blocked them in the ad network."
- **Connect a domain** - "Add this configured domain to Binom and assign it to this campaign."
- **Check postbacks** - "Why is this lead missing from the ad network? Find the click and show whether Binom sent the postback and how the network responded."
- **Update costs across all campaigns** - "Bring costs up to date" or "Update yesterday's costs." In my setup, the agent pulls spend for the requested period from the connected ad networks. Binom MCP + CLI updates Cost in the tracker and checks the totals.
- **Export stats** - "Export clicks, leads, sales, and cost for these campaigns."

The catalog lists **386 Binom API operations**. The package includes **30 MCP tools** and **38 CLI commands**.

[All MCP tools and CLI commands](docs/OPERATIONS.md#operation-reference)

## Data and access

The API key is stored in a local file on the computer running the connector. The MCP server and CLI use it to make HTTPS requests directly to the Binom API.

Collected reports are stored locally in an encrypted archive. The agent receives data from MCP responses for analysis.

A Binom admin API key can be used to connect. Access can be limited with an API key from a separate Binom user with the required permissions.

## Setup

[Codex](docs/clients/terminal.md#codex-cli-and-desktop), [Antigravity](docs/clients/editors.md#antigravity), [Claude Code](docs/clients/terminal.md#claude-code), [DeepSeek Harness](docs/clients/terminal.md#deepseek-harness), [OpenCode](docs/clients/terminal.md#opencode), [Cursor](docs/clients/editors.md#cursor), [GitHub Copilot](docs/clients/editors.md#github-copilot-in-vs-code), [Cline](docs/clients/editors.md#cline-in-vs-code)

[Compatibility](docs/QUICKSTART.md#platform-matrix)

`0.5.4` · [MIT](LICENSE) · <img src="docs/avatar.svg" width="16" height="18" align="absmiddle" alt=""> [Adsman](https://t.me/adsman) · <img src="docs/channel.svg" width="16" height="18" align="absmiddle" alt=""> [Telegram channel](https://t.me/adsman_channel) · [Chat](https://t.me/adsman_chat)
