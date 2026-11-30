# Binom MCP + CLI quick start

<a id="install-locally"></a>

## Install from local source

Use CPython 3.14. If using a source archive, extract it first. Run these
commands from the directory containing `pyproject.toml`.
Pip may fetch dependencies from the Python package index. See the
[platform matrix](#platform-matrix) for supported environments.

### Windows PowerShell

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
$binom = (Resolve-Path .\.venv\Scripts\binom-api.exe).Path
& $binom --version
```

### Linux and macOS shell

```sh
python3.14 -m venv .venv
binom_python="$PWD/.venv/bin/python"
binom="$PWD/.venv/bin/binom-api"
"$binom_python" -m pip install .
"$binom" --version
```

Once the CLI prints its version, [connect your tracker](#connect-one-tracker).

## Install from a local wheel

If a verified local wheel is already available, run the commands below in
the directory where the virtual environment should be created.

### Windows PowerShell

```powershell
$wheel = 'C:\path\to\binom_connector-0.5.4-py3-none-any.whl'
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install $wheel
$binom = (Resolve-Path .\.venv\Scripts\binom-api.exe).Path
& $binom --version
```

### Linux and macOS shell

```sh
wheel='/path/to/binom_connector-0.5.4-py3-none-any.whl'
python3.14 -m venv .venv
binom_python="$PWD/.venv/bin/python"
binom="$PWD/.venv/bin/binom-api"
"$binom_python" -m pip install "$wheel"
"$binom" --version
```

## MCP launcher

Use the absolute path to the server from the same environment in the client
configuration. On Windows it is `.venv/Scripts/binom-mcp-custom.exe`, and on
Linux and macOS it is `.venv/bin/binom-mcp-custom`. Use that client's native
configuration and the same absolute profile path in both the CLI and MCP.

For WSL, run the Linux launcher when the MCP client launches its subprocess
inside WSL. A client launching processes in Windows uses the Windows launcher
and profile paths. Keep the venv, profile and state accessible from the process
that runs Binom.

## Set up with an agent

Give your agent the GitHub link to this repo or open its local checkout in your client. Copy the prompt in your language.

**Русский**

```text
Установи Binom MCP + CLI из этого репо, подключи MCP к моему клиенту
и покажи, куда локально сохранить API-ключ и OpenAPI-экспорт.
Когда файлы будут готовы, привяжи профиль и проверь подключение.
```

**English**

```text
Install Binom MCP + CLI from this repo and add the MCP server to my client.
Show me where to save my API key and OpenAPI export locally.
Once the files are ready, bind the profile and verify the connection.
```

Enter the key in the local credential file. [Tracker setup](#connect-one-tracker)

## Platform matrix

| Platform | Installation and runtime evidence |
| --- | --- |
| Windows 11 x64 | CPython 3.14.6, clean wheel install, CLI and MCP stdio through the loopback HTTPS fixture. |
| Ubuntu 22.04 x64 in WSL2 | CPython 3.14.10, clean wheel install, CLI and MCP stdio through the loopback HTTPS fixture. |
| macOS on Apple Silicon (ARM64) | Binary dependencies checked for CPython 3.14. Native installation and runtime validation pending. |
| macOS on Intel (x64) | Outside the supported platforms with the current cryptography dependency. [cryptography changelog](https://cryptography.io/en/50.0.2/changelog/#v49-0-0) |

| MCP client | Verification |
| --- | --- |
| [Codex](clients/terminal.md#codex-cli-and-desktop) | Report read in the client |
| [Antigravity](clients/editors.md#antigravity) | Tool discovery in the app |
| [Claude Code](clients/terminal.md#claude-code) | Report read in the client |
| [DeepSeek Harness](clients/terminal.md#deepseek-harness) | Report read through the native CLI |
| [OpenCode](clients/terminal.md#opencode) | Report read in the client |
| [Cursor](clients/editors.md#cursor) | Direct server launch over stdio |
| [GitHub Copilot](clients/editors.md#github-copilot-in-vs-code) | Direct server launch over stdio |
| [Cline](clients/editors.md#cline-in-vs-code) | Tool discovery in the app |

On Binom 2.38.01, SDK 0.5.1 collected a live POST report for one campaign
over a closed UTC day. The 0.5.4 CLI and MCP reopened that collection
locally with zero tracker requests.

## Connect one tracker

1. You can use your Binom admin API key. To limit access, create a separate
   user under **Users**, choose its permissions and use that user's key.
   Find the key under **Settings → User** while signed in to the chosen
   account. The first report requires access to Tracker ID and reports for
   the selected campaigns. The split example also needs permission to read
   and edit the campaign configuration and to read the two offers.
   [Binom API documentation](https://docs.binom.org/api-v2.php)
2. Save a private text file called `binom.key` with the two lines below.
   In a local editor, enter your tracker origin and replace the entire
   placeholder `{your_api_key}` with your API key. On Windows,
   restrict access to the directory using its ACL. On POSIX, use mode
   `0700` for the directory and `0600` for the file.

```text
BINOM_URL=https://tracker.example
BINOM_API_KEY={your_api_key}
```

3. Export the OpenAPI JSON from your own authenticated `/api/doc` and save it privately as `openapi.json`. If the page embeds the declaration, copy the JSON inside the element whose ID is `swagger-data`. The CLI accepts its `spec` object wrapper as well as the OpenAPI document itself. Keep the original export beside the profile. The connector pins the file SHA-256, recognizes the supported operation shapes and uses the HTTPS origin you provide.
4. Create a profile and bind it with one authorized Tracker ID read. Use the
   existing directory containing both files and the exact HTTPS origin in your
   key file. Keep the profile path for later CLI and MCP calls.

### Windows PowerShell

```powershell
$privateDir = 'C:\path\to\private-binom'
$origin = 'https://tracker.example'
$profile = Join-Path $privateDir 'profile.json'
$keyFile = Join-Path $privateDir 'binom.key'
$schemaFile = Join-Path $privateDir 'openapi.json'
& $binom --profile $profile profile-init --access portable --origin $origin --credential-file $keyFile --schema-file $schemaFile
$setupId = [guid]::NewGuid().Guid
& $binom --profile $profile profile-bind --grant $setupId --authorization-ref 'Owner approved a Tracker ID read'
& $binom --profile $profile status
```

### Linux and macOS shell

```sh
private_dir='/path/to/private-binom'
origin='https://tracker.example'
profile="$private_dir/profile.json"
"$binom" --profile "$profile" profile-init --access portable --origin "$origin" --credential-file "$private_dir/binom.key" --schema-file "$private_dir/openapi.json"
setup_id=$("$binom_python" -c 'from uuid import uuid4; print(uuid4())')
"$binom" --profile "$profile" profile-bind --grant "$setup_id" --authorization-ref 'Owner approved a Tracker ID read'
"$binom" --profile "$profile" status
```

Use `portable` for reports grouped by source tokens. With either choice of
Binom API key, the local report grant restricts campaign IDs, requests,
bytes and time.
For fixed read-only reports, use `--access scoped` in `profile-init`. Its
groupings are `campaign`, `days`, `weeks`, `month`, `geoCountry`, `deviceType`,
`browserName` and `osName`. A scoped report accepts up to three of these
groupings with GET or four with a supported POST declaration. A source-token
grouping returns `scoped_report_grouping_not_supported` before any tracker
request. Custom report filters require `portable`.

Add `--ca-file` with the local PEM path to `profile-init` for a private CA.
If you know the expected Tracker ID, add `--expect-tracker-id` to `profile-bind`.
Repeat a saved binding with its original setup UUID. Check `credential_state`,
`binding_state` and `contract.state` in local status. `tracker_identity_permission_denied`
calls for a check of the key's Tracker ID permission. `api_contract_not_supported`
means the required shapes were unrecognized. `api_contract_pin_changed` means the
pinned local file changed. Set up and bind a fresh profile after a key or
declaration change and restart the stdio process.

## First campaign report

This example collects a joint **placement × creative** report. In your Binom
traffic source settings, check which token slot stores each value. The sample
source stores placement in Token 1 and creative in Token 2, so the report
uses `token_1` followed by `token_2`. Substitute your own token slots, a
campaign that the key can read and a closed day. For campaigns with the same
mapping, repeat `--campaign-id` in the grant, collection and search.

Use the bound `portable` profile and a finite `read` grant for those campaign
IDs. The interval below is one UTC day. It uses Binom's configured time basis,
shown as `tracker_default` in the result.

### Windows PowerShell

```powershell
$campaignId = '410000042'
$day = '2025-01-15'
$reportScope = @('--campaign-id', $campaignId, '--grouping', 'token_1', '--grouping', 'token_2',
    '--date-from', "${day}T00:00:00", '--date-to', "${day}T23:59:59", '--timezone', 'UTC')
$grant = [guid]::NewGuid().Guid
$collection = [guid]::NewGuid().Guid
& $binom --profile $profile grant --id $grant --authorization-ref 'Owner approved one campaign report' --action read --campaign-id $campaignId --requests 8 --bytes 1000000 --seconds 900
& $binom --profile $profile collect-report --grant $grant --collection $collection @reportScope --max-pages 3
```

### Linux and macOS shell

```sh
campaign_id='410000042'
day='2025-01-15'
grant=$("$binom_python" -c 'from uuid import uuid4; print(uuid4())')
collection=$("$binom_python" -c 'from uuid import uuid4; print(uuid4())')
"$binom" --profile "$profile" grant --id "$grant" --authorization-ref 'Owner approved one campaign report' --action read --campaign-id "$campaign_id" --requests 8 --bytes 1000000 --seconds 900
"$binom" --profile "$profile" collect-report --grant "$grant" --collection "$collection" --campaign-id "$campaign_id" --grouping token_1 --grouping token_2 --date-from "${day}T00:00:00" --date-to "${day}T23:59:59" --timezone UTC --max-pages 3
```

Selected fields from a completed synthetic collection.

```json
{
  "collection_id": "99d8ad10-536e-4367-861e-90086091ff01",
  "coverage": "all_observed_pages",
  "date_from": "2025-01-15 00:00:00",
  "date_to": "2025-01-15 23:59:59",
  "timezone": "UTC",
  "time_basis": "tracker_default",
  "groupings": ["token_1", "token_2"],
  "pages": 1,
  "leaf_row_count": 3,
  "totals": {"total_count": 5, "clicks": 9, "cost": "0.250000000000000003"}
}
```

`all_observed_pages` means the collector reached the reported end. A `partial`
collection cannot be replayed or exported as complete. The sample limits the
number of pages and requests. Size those bounds for your report window and
check coverage before using the result. `total_count` includes grouping levels.
Use `leaf_row_count` for the number of placement and creative pairs and
`totals` for Binom's whole-report clicks and exact Cost. Parent rows overlap
their children. The report provides page coverage without snapshot isolation.
In a complete report, `total_count: 0` means it is empty. An omitted metric or
`null` is unknown. `report_permission_denied` comes from the tracker's
reporting permissions.

For a simple campaign report with either profile, use only `--grouping campaign`
in both collection and search. In PowerShell, replace the two token groupings
in `$reportScope`. To choose an explicit attribution basis on a compatible
declaration, collect with `--http-method POST --time-basis clicked_at`
or `--http-method POST --time-basis conversed_at`. Pass the same time basis
to search. Match the period, timezone, time basis and currency in Binom
when comparing results.

## Find an existing report

Find a saved report by the exact campaign list, window, timezone, grouping
order, time basis and filters. Use the same profile that collected the report.

### Windows PowerShell

```powershell
$found = & $binom --profile $profile find-reports @reportScope | ConvertFrom-Json
$savedId = $found.latest_complete_collection_id
$savedId
```

### Linux and macOS shell

```sh
"$binom" --profile "$profile" find-reports --campaign-id "$campaign_id" --grouping token_1 --grouping token_2 --date-from "${day}T00:00:00" --date-to "${day}T23:59:59" --timezone UTC
```

The search takes the scope and returns `latest_complete_collection_id`.
Compare `fetched_at` in its matches if you need a particular historical fetch.
If the ID is `null`, the archive has no usable complete match. In an MCP
client, `binom_find_collected_reports` accepts the same scope. Search uses
zero tracker requests.

## Open the CLI report through MCP

Start the MCP server with the same absolute profile path and accessible state
directory. Call `binom_connection_status` and confirm the binding. Use the ID
found above as `collection_id` in `binom_read_collected_report`.

```json
{
  "collection_id": "99d8ad10-536e-4367-861e-90086091ff01"
}
```

The response contains the saved leaf rows, coverage, scope and whole-report
totals with `provider_requests: 0`. Use `next_offset` for further local pages
when `has_more` is true.

For all leaf rows in one CSV, export the same collection with the local CLI.
On POSIX, set `saved_id` to `latest_complete_collection_id` from the search.

```powershell
& $binom --profile $profile export-report --collection $savedId
```

```sh
saved_id='99d8ad10-536e-4367-861e-90086091ff01'
"$binom" --profile "$profile" export-report --collection "$saved_id"
```

Replace the sample ID with your actual search result. The export uses zero
tracker requests. Its receipt includes `destination`, `rows_written`, coverage
and whole-collection totals. The UTF-8 CSV contains the original leaf values.
In Excel, explicitly import the file as comma-delimited UTF-8. Before loading,
set external text and identifier columns, including token values, to **Text**
to preserve leading zeros and long IDs and keep formula-like values literal.
For exact decimal digits, also import the Cost column as **Text**. In the
Text Import Wizard, select the columns and choose **Text** in step 3.
[Excel Text Import Wizard](https://support.microsoft.com/en-us/excel/text-import-wizard)

Keep the credential, profile, state, CSV and OpenAPI export private.
For reports fetched directly through MCP and commands with readback, see
[Operations](OPERATIONS.md).

## Local tests

Run from the candidate clone after installing into `.venv`.

```powershell
.\.venv\Scripts\python.exe -m pip install pytest==9.1.1
.\.venv\Scripts\python.exe -m pytest -q tests
```

### Linux and macOS shell

```sh
.venv/bin/python -m pip install pytest==9.1.1
.venv/bin/python -m pytest -q tests
```

The tests start the installed CLI and stdio without a profile. The synthetic
tracker covers profile selection, the placement and creative collection,
local search, MCP read and CLI export. It also covers recovery when the
tracker saves an approved change and the response is lost.
