# Operations

A portable profile binds one HTTPS origin, one Tracker ID, one key fingerprint and a local OpenAPI export. The catalog verifies shapes operation by operation. Binom enforces the current API user's permissions in addition to the local grant. Each saved command binds the normalized request, operation, profile and contract fingerprint.

[MCP tools](#mcp-tool-reference) · [CLI commands](#cli-command-reference) · [Binom API catalog](#binom-api-catalog) · [Workflow examples](#fetch-a-report-through-mcp)

## Read permissions

A report grant includes `--action read` and one or more `--campaign-id` values. Declared reads use `--action api_read` and one `--allow-operation` for each required operation. Use campaign IDs for scoped campaign selectors. For other resources, the owner can add `--read-target OPERATION=/relative/path` for a concrete path or `--wide-read OPERATION` for a named catalog or monitor read. Use `api-describe --operation-id OPERATION` to inspect the path, parameters and effect.

A mutation uses a different command prepare/approval flow even when its HTTP method is GET. SDK verification begins before dispatch and uses a fresh readback where the workflow supports it. Generic operations whose policy says `provider_acknowledgement` report their response status. A successful acknowledgment has its own state.

## Fetch a report through MCP

Use the report grant and scope from the
[first campaign report](QUICKSTART.md#first-campaign-report).
Call `binom_collect_campaign_report` with a new collection UUID. Substitute the
sample values for your tracker, then open the completed collection through
`binom_read_collected_report` or `read-report` in the CLI.

```json
{
  "grant_id": "<grant UUID from the CLI>",
  "collection_id": "<new collection UUID>",
  "campaign_ids": ["410000042"],
  "groupings": ["token_1", "token_2"],
  "date_from": "2025-01-15T00:00:00",
  "date_to": "2025-01-15T23:59:59",
  "timezone": "UTC",
  "max_pages": 3
}
```

Use `portable` with a key that can read the campaign's reports for this
pair of source tokens. For a campaign-level report, use `["campaign"]`
with either profile. See
[Connect one tracker](QUICKSTART.md#connect-one-tracker) for the fixed
groupings available in `scoped`.

<a id="change-a-split-to-6040"></a>

## Set an even offer split

Use the `$binom` and `$profile` from the [quickstart](QUICKSTART.md#connect-one-tracker).
This example starts with two active offers at unequal weights in a
campaign's custom rotation and sets both to 50. Replace the example
campaign and offer IDs with yours. The example targets all paths in
the selected campaign.

```powershell
$campaignId = '410000042'
$offerA = '410000050'
$offerB = '410000051'
$splitRead = [guid]::NewGuid().Guid
$trackerId = (& $binom --profile $profile status | ConvertFrom-Json).tracker_id
& $binom --profile $profile grant --id $splitRead --authorization-ref 'Owner approved split inspection' --action api_read --campaign-id $campaignId --allow-operation get_v1_license_tracker_id --allow-operation get_v1_campaign_get --allow-operation get_v1_offer_get --read-target "get_v1_offer_get=/offer/$offerA" --read-target "get_v1_offer_get=/offer/$offerB" --requests 16 --bytes 2000000 --seconds 900
```

Prepare with CLI or call `binom_split` with `phase: "prepare"`, the same
`read_grant_id`, and the saved object as `spec`. The plan supplies the approval
values for this exact job.

```powershell
$splitSpec = @{
    job_id = [guid]::NewGuid().Guid
    tracker_id = $trackerId
    authorization_ref = 'Owner requested a 50/50 split proposal'
    campaign_ids = @($campaignId)
    action = 'weights'
    scope = @{ all_paths = $true }
    weights = @{ $offerA = 50; $offerB = 50 }
}
$splitFile = Join-Path (Split-Path -Parent $profile) "$($splitSpec.job_id)-split.json"
$splitSpec | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $splitFile -Encoding utf8
$plan = & $binom --profile $profile split --phase prepare --grant $splitRead --input-file $splitFile | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 12
```

Review the prepared weights and scope before approving. If the weights
already match, the plan returns `unchanged` and the job is complete.
Otherwise this one-campaign plan has one command. After reviewing it,
approve that exact command in the local CLI.

```powershell
$command = $plan.commands[0]
$approval = "$($command.id):$($command.fingerprint)"
& $binom --profile $profile grant --id $plan.write_grant_id --authorization-ref 'Owner approved this 50/50 plan' --action api_read --action api_write --campaign-id $campaignId --allow-operation get_v1_license_tracker_id --allow-operation get_v1_campaign_get --approve-command $approval --requests 16 --bytes 2000000 --seconds 900
```

Execute the approved job through CLI, or use `binom_split` with `phase: "execute"`
and the original `job_id` and `fingerprint`.

```powershell
$result = & $binom --profile $profile split --phase execute --job-id $plan.job_id --fingerprint $plan.fingerprint | ConvertFrom-Json
$result.commands[0] | Select-Object state, business_verified
```

After a verified update, the command reports `state: succeeded` and `business_verified: true`.
The command's `after` field contains its readback references. To display the
saved weights, read the campaign with the same grant and select the two offers.

```powershell
$saved = & $binom --profile $profile campaign --grant $plan.write_grant_id --id $campaignId | ConvertFrom-Json
$rotation = $saved.data.customRotation
$paths = @($rotation.defaultPaths) + @($rotation.rules | ForEach-Object { $_.paths })
$savedWeights = @($paths | ForEach-Object { $_.offers } |
    Where-Object { [string]$_.offerId -in @($offerA, $offerB) } |
    Select-Object offerId, weight)
$savedWeights | Format-Table -AutoSize
```

Check that both selected offers have a saved weight of `50` in every path where
they appear. The MCP call `binom_get_campaign` with the same `grant_id` and
`campaign_id` returns the weights in `data.customRotation.defaultPaths` and
`data.customRotation.rules[].paths`.

### Continue after a lost response

Open the original job with `split --phase inspect --job-id` or `binom_split`
with `phase: "inspect"`. Continue with the original approval and plan fingerprint.

```powershell
& $binom --profile $profile split --phase inspect --job-id $plan.job_id
& $binom --profile $profile split --phase resume --job-id $plan.job_id --fingerprint $plan.fingerprint
```

The MCP equivalent uses `phase: "resume"` with the same `job_id` and
`fingerprint`. The original journal provides the targets and prior submission.
The test `tests/test_quickstart.py` reproduces a saved campaign rename whose
response is interrupted. Reconciliation confirms the saved name using the
original command and exactly one provider write.

Other supported split planners handle pause, enable, equal weights, adding an existing offer and removing a branch within a custom rotation. Shared rotations have their own configuration workflow.

Use one editor for the campaign during a split change. The split reads the campaign, submits the full configuration and checks the result. A concurrent change between the preflight read and the full write can be overwritten. The receipt reports `server_cas=false`. Use a supported partial operation for fields it can update, such as a campaign name. The campaign PATCH lacks `customRotation`, so changing these weights uses the full write.

## Other verified workflows

Use the same three steps for supported changes. Prepare the plan, approve its command UUID and fingerprint in CLI, then execute with `api-execute` or `binom_execute_api_command`. The write grant must include the named verification reads and their object scope. Start with the operation's schema in the catalog.

| Family | Prepare in CLI | Prepare in MCP |
| --- | --- | --- |
| Campaign create, edit, patch, rename, domain and configured cost | `campaign-prepare --kind KIND` | `binom_prepare_campaign_change` |
| Campaign group, domain create or grouping, edit and attach an existing rotation, and the two Protect settings | `configuration-prepare --kind KIND` | `binom_prepare_configuration_change` |
| Set or clear a minus mark for an exact campaign, token and value | `mark-prepare` or `configuration-prepare --kind mark-clear` | `binom_prepare_report_mark` or `binom_prepare_configuration_change` |
| Historical single and batch costs | `campaign-prepare --kind recalculate` or `--kind recalculate_batch` | `binom_prepare_campaign_change` |
| Declared operations | `api-prepare --operation-id OPERATION` | `binom_prepare_api_command` |

For a newly created campaign, the write grant needs `--wide-read get_v1_campaign_get` so the verifier can read the ID assigned by Binom.

For `configuration-prepare`, put the selected fields in the JSON input file passed as `--input-file`. The same object is the MCP tool's `spec`.

| Kind | Input fields |
| --- | --- |
| `campaign-group` | `campaign_ids`, `group`, optional `max_pages` |
| `domain-create` | `domain_id` as a UUID, `host` |
| `domain-group` | `domain_ids`, `group_id` |
| `rotation-edit` | `rotation_id`, `changes` with the exact route fields |
| `rotation-bind` | `campaign_id`, `rotation_id` for a currently unattached campaign |
| `protect` | `campaign_ids`, `settings` with both VPN/proxy and bot flags for already readable settings |
| `mark-clear` | `target` with `campaign_id`, `token`, `token_value`, and the report limits |

An existing `close` mark is preserved. `mark-clear` only removes a verified `minus` mark. Both workflows verify the exact token value in the selected campaign.

Use `api-reconcile` or `binom_reconcile_api_command` after a lost response. Keep the original UUID and fingerprint. Use `api-command` or `binom_api_command_status` to inspect the existing journal offline.

## Recalculate costs in batch

Start with known amounts for each campaign and window, such as the spend in
your ad platform's export. Your external integration can supply these amounts
too. The connector submits them to Binom for recalculation. Use a `portable`
profile with a key permitted to update costs for both campaigns.

This synthetic input file sets the total cost in USD for two campaigns over
one UTC day. `COSTS` means total cost for the selected window.

```json
{
  "campaign_ids": ["410000042", "410000043"],
  "payload": {
    "tasks": [
      {
        "campaignId": 410000042, "model": "COSTS", "currency": "USD", "cost": "12.34",
        "dateFrom": "2025-01-15T00:00:00", "dateTo": "2025-01-15T23:59:59", "timezone": "UTC"
      },
      {
        "campaignId": 410000043, "model": "COSTS", "currency": "USD", "cost": "5.67",
        "dateFrom": "2025-01-15T00:00:00", "dateTo": "2025-01-15T23:59:59", "timezone": "UTC"
      }
    ]
  }
}
```

1. Use `campaign-prepare --kind recalculate_batch` with `--input-file`,
   a new `--command-id` and `--grant` for the task. Review the prepared
   command's campaign IDs, window, currency and amounts.
2. In the local CLI, use `--approve-command UUID:fingerprint` to authorize the
   exact command in a finite grant for both campaigns. Include `api_write`
   and `api_read` for `get_v1_license_tracker_id`. Submit with `api-execute`.
   An `accepted_async` response records acknowledgment. Keep the original
   command ID and fingerprint.
3. Wait for the original job to finish in **Monitor**. Then compare Binom's
   **Cost** per campaign against the submitted amounts for the same period,
   timezone, attribution basis, currency and any filters. Use a fully
   covered report or campaign stats for that comparison.

For a journaled completion, read the original Monitor job via
`get_v1_monitor_get_background_tasks` with a grant that allows that read.
Keep its and the matching Cost reads' `request_id` values. Pass those
encrypted observation references and the original fingerprint to
`cost-reconcile` or `binom_reconcile_cost_completion`. Inspect the result
before applying it to the local journal.

## Local reports, links and private files

Use [Find an existing report](QUICKSTART.md#find-an-existing-report) to get a collection ID before opening a saved report.
The archive lives on the machine running the connector. Encrypted collections
are bound to the selected origin, Tracker ID and credential fingerprint in
the profile's state directory. CLI and MCP can open the same collection
when they select that profile and can access its state.

Run `export-report --collection <UUID>` in the local CLI to save all leaves as one CSV. The plaintext file is written to the profile store's `exports` directory. An existing export is preserved.

An MCP client with shell access runs commands with the OS permissions you
give it. That access can include credentials, archive files, CSVs and the
CLI that creates approvals. Choose the client's file and shell permissions
accordingly and keep approval of writes under your control.

`read-report` and `binom_read_collected_report` read completed collections, including a summary grouped before filtering or pagination. `click-chain` and `binom_click_chain` inspect campaign routes and show how the click ID is passed. `lander-check` and `binom_lander_check` review the local integrated lander and source configuration. The checks use submitted snapshots and permitted configuration reads.

Import a closed local file with `private-import --source PATH --kind file`. For a declared secret use `--kind secret` and the returned UUID in a `$secret_ref` object. Use `private-info` or `binom_private_object_metadata` for metadata. The local CLI can export a private reference into the selected profile's state directory. The model can work with the UUID for a file or receipt.

Secret and sensitive-result references expose an opaque UUID and service metadata. Size and content hash stay in local storage. A detailed click read, such as `get_v1_click_info`, returns a private result reference. With local file access, use `private-export --ref UUID` to inspect the full permitted result. The exported file can contain a visitor's IP address, referrer and URLs.

`status` and `binom_connection_status` provide the guide's path within the installed distribution as `documentation`.

## Operation reference

[30 MCP tools](#mcp-tool-reference) · [38 CLI commands](#cli-command-reference) · [Binom API catalog](#binom-api-catalog)

The tables cover the `portable` profile. **Both** marks entries also available
in `scoped`. The scoped profile allows a fixed set of read-only tracker
operations and basic report groupings. Each profile uses the permissions of
the selected API key and the scope of the local grant.

### Common report inputs

| Input group | MCP arguments | CLI options |
| --- | --- | --- |
| Date window | `date_from`, `date_to`, `timezone` | `--date-from`, `--date-to`, `--timezone` |
| Report scope | `campaign_ids`, `groupings` and the date window | Repeat `--campaign-id` and `--grouping` as needed, and supply the date window |
| Sort | `sort_column`, `sort_type` | `--sort-column`, `--sort-type` |
| Page | `limit`, `offset` | `--limit`, `--offset` |
| Tracker request options | `http_method`, `time_basis`, `filters` | `--http-method`, `--time-basis`, repeatable `--filter NAME=VALUE` |

The default report method is GET. POST supports explicit attribution
(`clicked_at` or `conversed_at`) with a compatible API schema. Omit the
time basis to use the tracker's setting. Custom report filters require
`portable`. For report reads and collections, the grant must cover the
campaign IDs. [Read permissions](#read-permissions)

### MCP tool reference

#### Connection and declared API

| Tool | Inputs | What it does |
| --- | --- | --- |
| `binom_connection_status` **Both** | Optional `grant_id` | Reads profile, binding, version, tool count and remaining grant budget locally. |
| `binom_identity` **Both** | `grant_id` | Reads the current tracker ID and checks the profile binding. |
| `binom_api_catalog` **Both** | Optional `q`, `family`, `effect`, `limit`, `offset` | Searches the declared API operations locally. |
| `binom_api_describe` **Both** | `operation_id` | Shows an operation's method, path, inputs, response schema and effect locally. |
| `binom_api_read` **Both** | `grant_id`, `operation_id` and the operation's `path_parameters`, `query` or `body` | Calls a declared read under an `api_read` grant. Sensitive responses return a protected result reference. |

#### Reports and campaign data

| Tool | Inputs | What it does |
| --- | --- | --- |
| `binom_campaign_report` **Both** | `grant_id`, report scope, page, sort and tracker request options | Reads one fresh page of a campaign report. Returns rows, totals and page coverage. |
| `binom_collect_campaign_report` **Both** | `grant_id`, `collection_id`, report scope, sort and tracker request options. Optional `page_size`, `max_pages`, `max_rows`, `resume` | Collects bounded pages into an encrypted local report. Resume an incomplete collection with its original ID, scope and grant. |
| `binom_find_collected_reports` **Both** | Report scope, optional `time_basis`, `filters` and `limit` | Finds saved collections by the exact scope and identifies the latest complete match. |
| `binom_read_collected_report` **Both** | `collection_id`, optional `where`, `level`, page, sort or `summary` | Reads a complete saved report locally. Filters, sorts or groups the saved rows before returning the requested page. |
| `binom_settings` | `grant_id`, optional `kind` | Reads tracker info, the API user's role, report settings or columns. Values are `info`, `role`, `stats_settings` and `columns`. |
| `binom_campaign_catalog` | `grant_id`, optional page | Returns a page of campaign names and IDs from the short campaign catalog. |
| `binom_get_campaign` | `grant_id`, `campaign_id` | Reads the current full configuration of one campaign. |
| `binom_campaign_link` | `grant_id`, `campaign_id` | Returns the campaign's tracking URL. Use `binom_click_chain` to inspect its routing. |
| `binom_traffic_source` | `grant_id`, `source_id` | Reads one traffic source's current configuration and token mapping. |
| `binom_groupings` | `grant_id`, `campaign_ids` | Lists available report groupings for the selected campaigns. |
| `binom_campaign_stats` | `grant_id`, date window, page, sort and optional `status` | Returns one page of campaign statistics with totals. Status choices are `all`, `active`, `with_traffic` and `deleted`. |

#### Changes, marks and reconciliation

| Tool | Inputs | What it does |
| --- | --- | --- |
| `binom_prepare_api_command` | New `command_id`, `operation_id` and its `path_parameters`, `query`, `body` or `files` | Validates and seals a declared write or probe locally. Returns the UUID and fingerprint for approval. Use protected references for files and secret fields. |
| `binom_execute_api_command` | `grant_id`, `command_id` | Submits the approved command once and performs readback when supported. |
| `binom_reconcile_api_command` | `grant_id`, original `command_id` | Checks the saved outcome and reads the current tracker state where supported, with zero mutation resends. |
| `binom_api_command_status` | `command_id` | Opens the local journal entry with its fingerprint, progress and verification result. |
| `binom_cancel_api_command` | `command_id` | Cancels a prepared command locally before dispatch. |
| `binom_prepare_campaign_change` | `grant_id`, `command_id`, `action` and applicable `campaign_ids`, `changes` or `payload` | Prepares a campaign change or a historical Cost recalculation. Reads the campaign when verification requires it. |
| `binom_prepare_configuration_change` | `grant_id`, `command_id`, `kind`, `spec` | Prepares a verified group, domain, rotation, Protect or mark-clear change. See the input fields for each kind. [Configuration kinds](#other-verified-workflows) |
| `binom_prepare_report_mark` | `grant_id`, `command_id`, `scope` | Reads the exact report row and prepares a `minus` mark. An existing `close` mark is preserved. |
| `binom_read_report_mark` | `grant_id`, `scope` | Reads the mark on the exact campaign, token and value from a bounded report. |
| `binom_split` | `phase`. Use `spec` and `read_grant_id` for `view` or `prepare`. Use `job_id` for `inspect` and add `fingerprint` for `execute` or `resume` | Views, prepares, applies or resumes one job for selected offer branches. Portable execution uses explicit preparation and CLI approval. [Split walkthrough](#set-an-even-offer-split) |
| `binom_reconcile_cost_completion` | Original `command_id`, saved `evidence`, optional `apply` | Verifies a submitted Cost job against saved Monitor and report evidence without HTTP. `apply` records the result in the local journal. |

#### Click routing and local files

| Tool | Inputs | What it does |
| --- | --- | --- |
| `binom_click_chain` | `spec` with `tracker_id`, `campaign_id` and one of `snapshot`, `snapshot_ref` or `grant_id` | Projects the campaign's routes and parameter names from saved data or scoped configuration reads. Tracking URLs remain unopened. |
| `binom_lander_check` | `spec` with `tracker_id`, `source_id` and `file_ref` for an integrated lander. Provide `binom_version`, `source_snapshot`, `click_url`, `url_customization`, `targets` and `token_expectations` as needed | Checks an imported lander locally. Set `mode` to `direct` for a direct route with no imported file. |
| `binom_private_object_metadata` **Both** | `ref` | Returns safe local metadata for a protected reference. Ordinary files also expose size and SHA-256. |

### CLI command reference

Run `binom-api --profile PATH COMMAND --help` for flags, defaults and
accepted values. Place the global `--profile` option before the command.
Use `binom-api --version` to check the installed version.

#### Profile and grants

| Command | Main options | What it does |
| --- | --- | --- |
| `profile-init` **Both** | `--origin`, `--credential-file`, `--schema-file`, optional `--access`, `--state-dir`, `--ca-file` | Creates a local profile for the selected HTTPS tracker and pins its API export. |
| `profile-bind` **Both** | `--grant`, `--authorization-ref`, optional `--expect-tracker-id` | Verifies the selected tracker with one authorized identity read and stores the binding. An already bound profile can be reopened locally. |
| `status` **Both** | Optional `--grant` | Shows local version, profile, contract and grant state with zero tracker requests. |
| `grant` **Both** | `--id`, `--authorization-ref`, `--action`. Add `--campaign-id`, `--allow-operation`, `--read-target`, `--wide-read` and `--approve-command` as needed. Optional `--requests`, `--bytes`, `--seconds`, `--contract-sha256` | Records authorization for specific reads or approved changes with finite limits. Scoped profiles allow read grants. |
| `approve-commands` | `--grant`, `--authorization-ref`, repeatable `--approve-command UUID:fingerprint` | Adds exact command approvals to the same authorized task. The original budget and expiry still apply. |
| `identity` **Both** | `--grant` | Reads the tracker ID and compares it with the bound tracker. |

#### Declared API and command journal

| Command | Main options | What it does |
| --- | --- | --- |
| `api-catalog` **Both** | Optional `--q`, `--family`, `--effect`, page | Searches the declared API operations locally. |
| `api-describe` **Both** | `--operation-id` | Shows the selected operation's schema, effect and accepted parameter types. |
| `api-read` **Both** | `--grant`, `--operation-id`, optional `--input-file` | Reads one authorized declared operation. Supply its path, query and body fields as a local JSON envelope. |
| `api-prepare` | `--command-id`, `--operation-id`, optional `--input-file` | Prepares a declared write or probe with exact inputs. Returns the fingerprint for CLI approval. |
| `api-execute` | `--grant`, `--command-id` | Sends the exact approved command once and verifies supported changes. |
| `api-reconcile` | `--grant`, original `--command-id` | Checks the outcome of an existing command through evidence and supported readback, with zero mutation resends. |
| `api-command` | `--command-id` | Reads one saved command and its verification state locally. |
| `api-cancel` | `--command-id` | Cancels an unsent prepared command in the local journal. |

#### Reports and campaign data

| Command | Main options | What it does |
| --- | --- | --- |
| `report` **Both** | `--grant`, report scope, page, sort and tracker request options | Reads one page of a fresh campaign report. |
| `collect-report` **Both** | `--grant`, `--collection`, report scope, sort and tracker request options. Optional `--page-size`, `--max-pages`, `--max-rows`, `--resume` | Saves bounded report pages in an encrypted local collection. Resume with the original collection, scope and grant. |
| `find-reports` **Both** | Report scope, optional `--time-basis`, `--filter`, `--limit` | Searches previous collections locally by exact scope. |
| `read-report` **Both** | `--collection`, optional `--where`, `--level`, page, sort or `--summary-file` | Reads or summarizes a complete saved collection locally. |
| `export-report` **Both** | `--collection` | Saves the full set of leaf rows from a complete collection as a local CSV with exact decimal values. |
| `settings` | `--grant`, optional `--kind` | Reads tracker info, role, report settings or columns. |
| `catalog` | `--grant`, optional page | Reads one page of the tracker campaign catalog. For API operations use `api-catalog`. |
| `campaign` | `--grant`, `--id` | Reads one current campaign configuration. |
| `link` | `--grant`, `--id` | Returns the selected campaign's tracking URL. |
| `source` | `--grant`, `--id` | Reads one traffic source and its token configuration. |
| `groupings` | `--grant`, repeatable `--campaign-id` | Lists report groupings for the specified campaigns. |
| `stats` | `--grant`, date window, page, sort, optional `--status` | Reads one statistics page with totals and the requested campaign status filter. |

#### Campaign changes, marks and reconciliation

| Command | Main options | What it does |
| --- | --- | --- |
| `campaign-prepare` | `--grant`, `--command-id`, `--kind`, `--input-file` | Prepares create, edit, patch, rename, domain, configured cost, or single and batch historical cost changes. Uses `campaign_ids`, `changes` and `payload` as applicable. |
| `configuration-prepare` | `--grant`, `--command-id`, `--kind`, `--input-file` | Prepares the configuration workflow from its local JSON spec. [Configuration kinds](#other-verified-workflows) |
| `mark-prepare` | `--grant`, `--command-id`, `--input-file` | Reads the exact report row and prepares its `minus` mark. |
| `mark-read` | `--grant`, `--input-file` | Reads the exact report row and returns its mark. |
| `split` | `--phase`. Use `--grant` and `--input-file` for `view` or `prepare`. Use `--job-id` for `inspect` and add `--fingerprint` for `execute` or `resume` | Changes or inspects offer branches through an approved job. [Split walkthrough](#set-an-even-offer-split) |
| `cost-reconcile` | `--command-id`, `--evidence-file`, optional `--apply` | Reviews saved evidence for a submitted Cost job. Apply the verified result to the local journal when ready. |
| `rotation-retry` | `--command-id`, `--grant`, `--retry-grant`, `--confirmation-file` | Handles a previously unconfirmed standalone rotation create under the original command ID. A single resend requires confirmed non-effect, a fresh absence check and exact approval. |

#### Click routing and local files

| Command | Main options | What it does |
| --- | --- | --- |
| `click-chain` | `--input-file` | Inspects campaign routes and query parameters using the same JSON spec as the MCP tool. |
| `lander-check` | `--input-file`, optional `--file` | Checks an integrated lander from a local file or a protected reference. Direct mode works without a file. |
| `private-import` | `--source`, `--kind`, optional `--content-type` | Encrypts a local file and returns a UUID. Kinds are `file`, `secret` and `lander_input`. |
| `private-info` **Both** | `--ref` | Shows safe local metadata for a protected reference. |
| `private-export` | `--ref` | Writes the referenced bytes to a local plaintext export. An existing export is preserved. |

### Input files and request objects

Use the same object for each matching CLI and MCP input.

| Workflow | JSON fields |
| --- | --- |
| Declared API request | The CLI `--input-file` accepts `path_parameters`, `query`, `body` and `files` as applicable. MCP takes the fields as arguments. Use `api-describe` for the operation's required fields. For multipart writes, map each field to a private file UUID in `files`. Secret fields use a `$secret_ref` object. |
| Report mark | Pass `campaign_id`, `token`, `token_value`, `timezone`, `page_size` and `max_pages`. Use the object as `scope` in MCP or `--input-file` in CLI. |
| Local report summary | Use `summary` in MCP or `--summary-file` in CLI. The object accepts `where`, `group_by`, `metrics`, `having`, `sort_column`, `sort_type`, `limit` and `offset`. Each `having` condition specifies `metric`, `op` (`eq` or `gt`) and `value`. Choose dimensions and additive metrics from the saved report. |
| Cost completion | Use `evidence` in MCP or `--evidence-file` in CLI. Include `command_id`, `fingerprint`, `authorization_ref`, `outcome`, `monitor_request_id`, `monitor_request`, `monitor_timezone`, `job_ids` and `reports`. Each report names its `target_index`, `kind`, `request_id` and original `parameters`. Use `finished` for a completed job or `superseded` with the verified successor's ID in `superseded_by`. [Cost workflow](#recalculate-costs-in-batch) |
| Standalone rotation retry | The `--confirmation-file` accepts the original `dispatch_id` and `fingerprint`, the confirmed `outcome` value `not_applied`, and a `confirmation_ref` for that evidence. The retry still verifies absence in Binom before it can send the original command. |

For a new report collection, the report scope and the collection UUID are
fixed for that run. Use a new UUID to collect a fresh report. Read a complete
collection locally with its existing UUID. [Open a saved report](QUICKSTART.md#open-the-cli-report-through-mcp)

### Binom API catalog

The full catalog contains 386 declared operations. Your API export and the
selected profile determine which are available for the target tracker.
Use `api-catalog` or `binom_api_catalog` to filter by family, effect or search
text. Use `api-describe` or `binom_api_describe` to inspect the selected
operation's inputs and effect. The following commands use a configured
portable profile to find campaign reads and inspect one of them.

```sh
binom-api --profile PATH api-catalog --q campaign --effect read --limit 10
binom-api --profile PATH api-describe --operation-id get_v1_campaign_get
```

The catalog reports `read`, `sensitive_read`, `write` or `probe`.
Choose the workflow using that effect. Some operations declared as HTTP GET
have a write or probe effect. [Prepare and verify changes](#other-verified-workflows)
