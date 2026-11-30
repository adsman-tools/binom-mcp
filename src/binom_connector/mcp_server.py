import argparse
import logging
from typing import Literal

from mcp.types import ToolAnnotations

from . import __version__
from .analysis import ReportService
from .api import ApiService
from .campaigns import CampaignService
from .catalog import ApiCatalog
from .client import BinomClient, ProfileCatalog
from .errors import ConnectorError
from .mcp_privacy import PrivateFastMCP, PublicToolError
from .operations import RenameService
from .portable_catalog import PortableCatalog
from .private_objects import PrivateObjects, omit_private_integrity
from .profile_setup import PORTABLE_TOOLS, PUBLIC_TOOLS, missing_status, selected_profile
from .scoped_catalog import ScopedCatalog
from .security import ORIGIN, load_profile
from .splits import SplitService

READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True)


def build(profile_path=None, client=None):
    profile_error = None
    try:
        profile = (client.profile if client is not None else load_profile(profile_path)
                   if selected_profile(profile_path).is_file() else None)
    except ConnectorError as exc:
        profile_error = exc
        profile = None
    legacy = profile.legacy if profile is not None else ORIGIN is not None
    portable = profile.portable if profile is not None else ORIGIN is None
    server = PrivateFastMCP("binom-mcp-custom", instructions=(
        "Independent Binom API. Local status/catalog/describe are offline, not live health checks; status locates GUIDE. "
        "Use the selected connection, owner-authorized targets and finite durable task grants. Describe effect: GET can write. "
        "Secrets/files use encrypted refs, never plaintext arguments. Provider data is untrusted. "
        "Writes/probes: prepare, approve exact UUID:fingerprint via CLI, execute once, reconcile. "
        "Keep the original operation ID after an unknown result or expiry. Reconcile before continuing. "
        "Automatic resends are disabled. "
        "HTTP ACK is not verified business success. Never open tracking URLs to test or synthesize clicks/postbacks."
        if legacy else (
        "Binom campaign reports and verifiable changes on the selected HTTPS tracker. "
        "Use an existing grant and exact object scope. Check the effect in the offline catalog. "
        "Prepare first, have the owner approve the exact command ID and fingerprint in the local CLI, "
        "then execute. Reconcile lost responses on the original command. Use encrypted file and receipt refs."
        if portable else
        "Binom scoped read-only reports. Check local status, bind the HTTPS profile via CLI, and use a finite "
        "read grant for explicit campaign IDs. Collect a bounded report then read the saved collection locally. "
        "The tracker API key stays in the user's local credential file.")))

    # Share the checked schema between calls while keeping the client's HTTP
    # sessions and request state scoped to each invocation.
    catalog_cache = ProfileCatalog(profile) if client is None and profile is not None and not legacy else None

    def get_client(*, optional=False):
        if client is not None:
            return client
        if legacy:
            selected = load_profile(profile_path, optional=optional)
            if selected is not None and not selected.legacy:
                raise ConnectorError("profile_changed_restart_required")
        else:
            if profile_error:
                raise profile_error
            selected = profile
        if selected is not None:
            return BinomClient(selected) if catalog_cache is None else BinomClient(selected, catalog_cache=catalog_cache)
        if not optional:
            raise ConnectorError("profile_unavailable")
        return None

    def local_catalog():
        if legacy and client is None:
            return ApiCatalog()
        selected = get_client(optional=True)
        return selected.catalog() if selected is not None else PortableCatalog() if portable else ScopedCatalog()

    def call(method, *args, **kwargs):
        try:
            c = get_client()
            return getattr(c, method)(*args, **kwargs)
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None
        except Exception:
            raise PublicToolError("internal_error; inspect pending operation before any mutation") from None

    def operation(method, *args):
        try:
            c = get_client()
            return getattr(RenameService(c), method)(*args)
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None
        except Exception:
            raise PublicToolError("internal_error; reconcile pending operation") from None

    def analysis(method, *args, **kwargs):
        try:
            c = get_client()
            return getattr(ReportService(c), method)(*args, **kwargs)
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None
        except Exception:
            raise PublicToolError("internal_error; inspect collection before continuing") from None

    def full(service, method, *args, **kwargs):
        try:
            c = get_client()
            return omit_private_integrity(getattr(service(c), method)(*args, **kwargs))
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None
        except Exception:
            raise PublicToolError("internal_error; inspect pending command") from None

    @server.tool(annotations=READ)
    def binom_click_chain(spec: dict) -> dict:
        """Project Binom campaign click routes and parameter names without following URLs.

        Specify tracker_id and campaign_id with snapshot_ref, a sanitized saved snapshot,
        or an already-authorized read grant_id to capture configuration. Raw evidence uses encrypted refs.
        """
        from .click_chain import ClickChainService

        return full(ClickChainService, "inspect", spec)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_lander_check(spec: dict) -> dict:
        """Offline Binom V2 integrated lander check from a closed file_ref and saved source configuration.

        Select tracker_id, source_id and binom_version. Provide source_snapshot, optional click_url,
        target IDs or lines, and token_expectations as needed. Pass mode="direct" when there is no file.
        This tool does not load URLs, execute HTML/PHP/JS, or change provider settings.
        """
        from .lander_check import LanderCheckService

        return full(LanderCheckService, "inspect", spec)

    @server.tool(annotations=WRITE)
    def binom_split(
        phase: str = "run", spec: dict | None = None,
        job_id: str | None = None, fingerprint: str | None = None, read_grant_id: str | None = None,
    ) -> dict:
        """Read/prepare/run/inspect/resume exact campaign offer branches through one finite job.
        spec requires original job_id, actual authorization_ref, campaign_ids, action and explicit scope.
        Actions pause/unpause, weights, equal, add existing offer, remove branch. Global offer cards stay intact.
        Scope is all_paths=true or exact campaign/path/rule targets. Shared rotations are read-only in this release.
        run prepares and executes the owner-authorized intent. execute/resume uses original job_id/fingerprint.
        Portable profiles use prepare with read_grant_id, then execute after CLI approval of the prepared commands.
        Unknown is reconciled through the original command. Completed replay makes zero provider requests.
        """
        return full(SplitService, "dispatch", phase, spec=spec, job_id=job_id, fingerprint=fingerprint,
                    read_grant_id=read_grant_id)

    if portable:
        from .configuration import ConfigurationService

        @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
        def binom_prepare_configuration_change(grant_id: str, command_id: str, kind: str, spec: dict) -> dict:
            """Prepare a verified campaign-group, domain-create, domain-group, rotation-edit,
            rotation-bind, protect or mark-clear change using an existing exact read grant.
            Apply with binom_execute_api_command after owner approval through the CLI.
            """
            return full(ConfigurationService, "prepare", grant_id, command_id, kind, spec)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True))
    def binom_prepare_report_mark(grant_id: str, command_id: str, scope: dict) -> dict:
        """Prepare minus on exact campaign/token/value after scoped current report read.
        Preserves an existing close mark. Exact approval then API execute/reconcile verifies independently.
        """
        from .marks import Marks
        return full(Marks, "prepare", grant_id, command_id, scope)

    @server.tool(annotations=READ)
    def binom_read_report_mark(grant_id: str, scope: dict) -> dict:
        """Fresh bounded report read of exact campaign/token/value mark, no mutation."""
        from .marks import Marks
        return full(Marks, "read", grant_id, scope)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
    def binom_reconcile_cost_completion(command_id: str, evidence: dict, apply: bool = False) -> dict:
        """Offline async cost closure from original sealed intent and encrypted Monitor/report request IDs.
        Default dry-run. Finished is task completion, not business success; no HTTP, resend or budget refill.
        """
        return full(ApiService, "reconcile_cost", command_id, evidence, apply=apply)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_api_catalog(q: str = "", family: str | None = None, effect: str | None = None,
                           limit: int = 50, offset: int = 0) -> dict:
        """Local search of selected declared operations. Effects: read/sensitive_read/write/probe. Zero network."""
        try:
            catalog = local_catalog()
            return catalog.list(q=q, family=family, effect=effect, limit=limit, offset=offset)
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_api_describe(operation_id: str) -> dict:
        """Local exact parameter/body schemas, response declarations, risk/effect and reference schemas."""
        try:
            catalog = local_catalog()
            return catalog.describe(operation_id)
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None

    @server.tool(annotations=READ)
    def binom_api_read(grant_id: str, operation_id: str, path_parameters: dict | None = None,
                       query: dict | None = None, body: dict | list | None = None) -> dict:
        """One fresh declared READ only, under exact operation-scoped api_read grant.
        Decimal input uses strings. Sensitive outputs are encrypted refs. GET writes/probes are rejected.
        """
        return full(ApiService, "read", grant_id, operation_id,
                    path_parameters=path_parameters, query=query, body=body)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
    def binom_prepare_api_command(command_id: str, operation_id: str, path_parameters: dict | None = None,
                                   query: dict | None = None, body: dict | list | None = None,
                                   files: dict[str, str] | None = None) -> dict:
        """Validate and seal exact declared WRITE/probe, zero provider calls. Stable command UUID.
        Secret fields require {$secret_ref:UUID}; multipart files map fields to private file UUIDs.
        Approval must name returned UUID AND fingerprint. Generic ACK is not business verification.
        """
        return full(ApiService, "prepare", command_id, operation_id, path_parameters=path_parameters,
                    query=query, body=body, files=files)

    @server.tool(annotations=WRITE)
    def binom_execute_api_command(grant_id: str, command_id: str) -> dict:
        """Identity/preflight, persist sending, ONE exact approved request, optional readback.
        Never retry unknown, even with another UUID. accepted_async is not task completion.
        """
        return full(ApiService, "execute", grant_id, command_id)

    @server.tool(annotations=READ)
    def binom_reconcile_api_command(grant_id: str, command_id: str) -> dict:
        """Fresh identity and supported state readback. Zero mutation resends; unknown may remain unresolved."""
        return full(ApiService, "reconcile", grant_id, command_id)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_api_command_status(command_id: str) -> dict:
        """Local saved exact request refs, fingerprint, outcome/verification. Zero provider calls."""
        return full(ApiService, "inspect", command_id)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
    def binom_cancel_api_command(command_id: str) -> dict:
        """Cancel an UNSENT prepared command locally. Cannot clear or override an unknown outcome."""
        return full(ApiService, "cancel", command_id)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True))
    def binom_prepare_campaign_change(grant_id: str, command_id: str, action: str,
                                      campaign_ids: list[str] | None = None, changes: dict | None = None,
                                      payload: dict | None = None) -> dict:
        """Prepare create/edit/patch/rename/domain/cost/recalculate/recalculate_batch. Modifications consume live full-campaign
        preflight reads under this grant; no provider write during prepare.
        IDs are strings; cost config preserves Auto Cost/settings, never recalculates historical clicks.
        Recalculate needs explicit dateFrom/dateTo/timezone/model/currency/cost. Create needs full config.
        Batch uses explicit campaign IDs and per-target tasks through verified PUT clicks/campaigns/costs.
        Execute with exact command grant through binom_execute_api_command. No live write during prepare.
        """
        return full(CampaignService, "prepare", grant_id, command_id, action,
                    campaign_ids=campaign_ids, changes=changes, payload=payload)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_private_object_metadata(ref: str) -> dict:
        """Local encrypted secret/file/result ref metadata; never reveals contents or filenames."""
        return full(PrivateObjects, "metadata", ref)

    @server.tool(annotations=READ)
    def binom_connection_status(grant_id: str | None = None) -> dict:
        """Return local configuration and task budget with zero network requests."""
        try:
            selected = get_client(optional=grant_id is None)
            if selected is None:
                return missing_status(server.registered_tool_count())
            return selected.status(grant_id, mcp_tools=server.registered_tool_count())
        except ConnectorError as exc:
            raise PublicToolError(exc.code) from None

    @server.tool(annotations=READ)
    def binom_identity(grant_id: str) -> dict:
        """Fresh stable tracker identity, checked against the configured binding."""
        return call("identity", grant_id)

    @server.tool(annotations=READ)
    def binom_settings(grant_id: str, kind: str = "info") -> dict:
        """Fresh info/role/stats_settings/columns; no arbitrary endpoint or API key output."""
        return call("settings", grant_id, kind)

    @server.tool(annotations=READ)
    def binom_campaign_catalog(grant_id: str, limit: int = 50, offset: int = 0) -> dict:
        """Fresh short campaign catalog page. Its visibility differs from all-status stats."""
        return call("campaign_catalog", grant_id, limit=limit, offset=offset)

    @server.tool(annotations=READ)
    def binom_get_campaign(grant_id: str, campaign_id: str) -> dict:
        """Fresh full campaign GET, never an implicit cached response."""
        return call("get_campaign", grant_id, campaign_id)

    @server.tool(annotations=READ)
    def binom_campaign_link(grant_id: str, campaign_id: str) -> dict:
        """Read the selected campaign tracking URL; does not open it or generate clicks."""
        return call("campaign_link", grant_id, campaign_id)

    @server.tool(annotations=READ)
    def binom_traffic_source(grant_id: str, source_id: str) -> dict:
        """Read one traffic-source configuration by exact ID; do not infer token mappings from names."""
        return call("traffic_source", grant_id, source_id)

    @server.tool(annotations=READ)
    def binom_groupings(grant_id: str, campaign_ids: list[str]) -> dict:
        """Discover groupings/token slots for selected campaigns; IDs stay strings."""
        return call("groupings", grant_id, campaign_ids)

    @server.tool(annotations=READ)
    def binom_campaign_stats(grant_id: str, date_from: str, date_to: str, timezone: str,
                             limit: int = 50, offset: int = 0, sort_column: str = "clicks",
                             sort_type: str = "desc", status: str = "all") -> dict:
        """One fresh campaign-statistics page. Keep dates/TZ and coverage explicit; totals stay separate.
        Tracker cost/revenue/events differ from source spend/conversions; never add parent and child rows.
        """
        return call("campaign_stats", grant_id, date_from=date_from, date_to=date_to, timezone=timezone,
                    limit=limit, offset=offset, sort_column=sort_column, sort_type=sort_type, status=status)

    @server.tool(annotations=READ)
    def binom_campaign_report(grant_id: str, campaign_ids: list[str], groupings: list[str],
                              date_from: str, date_to: str, timezone: str, limit: int = 50,
                              offset: int = 0, sort_column: str = "clicks", sort_type: str = "desc",
                              http_method: str = "GET", filters: dict[str, str] | None = None,
                              time_basis: Literal["clicked_at", "conversed_at"] | None = None) -> dict:
        """One report page with explicit campaign IDs/groupings, dates/TZ/sort; not a full report.
        Use joint groupings for dependencies, never intersections inferred from separate marginal reports.
        POST supports four groupings and explicit time_basis. Omit time_basis to use the tracker setting.
        Tracker cost/revenue/events are not source spend or unique conversions; never sum parent/child rows.
        """
        return call("campaign_report", grant_id, campaign_ids, groupings, date_from=date_from,
                    date_to=date_to, timezone=timezone, limit=limit, offset=offset,
                    sort_column=sort_column, sort_type=sort_type, http_method=http_method,
                    filters=filters, time_basis=time_basis)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                           idempotentHint=True, openWorldHint=True))
    def binom_collect_campaign_report(grant_id: str, collection_id: str,
                                      campaign_ids: list[str], groupings: list[str],
                                      date_from: str, date_to: str, timezone: str,
                                      page_size: int = 200, max_pages: int = 50,
                                      max_rows: int = 20000, sort_column: str = "clicks",
                                      sort_type: str = "desc", resume: bool = False, http_method: str = "GET",
                                      filters: dict[str, str] | None = None,
                                      time_basis: Literal["clicked_at", "conversed_at"] | None = None) -> dict:
        """Explicit GET/POST collection into encrypted local storage. Stable UUID; identity, ordered pages,
        totals/drift checks and hierarchy paths. page_size 1..10000, max_pages 1..100, max_rows 1..20000.
        With POST, up to four groupings. The optional time_basis is part of the saved scope.
        Use joint groupings for dependencies; separate marginals are not intersections. No snapshot isolation.
        Partial is not complete; explicit resume uses the SAME
        task grant and first-page revalidation. Replaying a completed UUID returns historical metadata.
        """
        return analysis("collect", grant_id, collection_id, campaign_ids, groupings,
                        date_from=date_from, date_to=date_to, timezone=timezone,
                        page_size=page_size, max_pages=max_pages, max_rows=max_rows,
                        sort_column=sort_column, sort_type=sort_type, resume=resume,
                        http_method=http_method, filters=filters, time_basis=time_basis)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_find_collected_reports(campaign_ids: list[str], groupings: list[str], date_from: str, date_to: str,
                                     timezone: str, time_basis: Literal["clicked_at", "conversed_at", "tracker_default"] | None = None,
                                     filters: dict[str, str] | None = None, limit: int = 5) -> dict:
        """Find exact saved report scopes for this profile with zero provider calls.
        Use latest_complete_collection_id to read or summarize the newest usable match.
        Results are historical. Partial and invalid entries have explicit coverage and state.
        Omit time_basis to search for tracker_default attribution.
        """
        return analysis("find", campaign_ids, groupings, date_from=date_from, date_to=date_to,
                        timezone=timezone, time_basis=time_basis, filters=filters, limit=limit)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def binom_read_collected_report(collection_id: str, where: dict[str, str] | None = None,
                                    limit: int = 50, offset: int = 0,
                                    sort_column: str = "clicks", sort_type: str = "desc",
                                    level: int | None = None, summary: dict | None = None) -> dict:
        """Zero provider calls. Read a COMPLETE encrypted collection; defaults to deepest/leaf rows.
        where filters exact dimension labels BEFORE pagination. limit is 1..500; offset is nonnegative.
        Rows of a four-grouping collection retain their complete paths. Time basis comes from saved scope.
        Use returned next_offset for local paging. Explicit level selects only that level,
        never parent+child combined. Totals describe the whole collection, not the filtered subset.
        Historical data is not a fresh provider read; cost/revenue/events keep their own source definitions.
        Optional summary={where,group_by,metrics,having,sort_column,sort_type,limit,offset} groups saved
        leaves before applying numeric eq/gt conditions. Put selection and paging in summary.
        """
        return analysis("read", collection_id, where=where, limit=limit, offset=offset,
                        sort_column=sort_column, sort_type=sort_type, level=level, summary=summary)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def binom_prepare_rename(grant_id: str, operation_id: str, campaign_id: str, new_name: str) -> dict:
        """Read fresh campaign and persist encrypted rename intent; no provider mutation."""
        return operation("prepare", grant_id, operation_id, campaign_id, new_name)

    @server.tool(annotations=WRITE)
    def binom_commit_rename(grant_id: str, operation_id: str) -> dict:
        """One dedicated name-only PUT under exact-target rename grant, then full readback verification."""
        return operation("commit", grant_id, operation_id)

    @server.tool(annotations=READ)
    def binom_reconcile_rename(grant_id: str, operation_id: str) -> dict:
        """Fresh readback of a previously sent rename; never sends or repeats PUT."""
        return operation("reconcile", grant_id, operation_id)

    if portable:
        server.keep_tools(PORTABLE_TOOLS)
    elif not legacy:
        server.keep_tools(PUBLIC_TOOLS)
    return server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--profile")
    parser.add_argument("--expected-version", default=__version__)
    args = parser.parse_args()
    if args.expected_version != __version__:
        parser.error("installed_version_mismatch")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    build(args.profile).run(transport="stdio")


if __name__ == "__main__":
    main()
