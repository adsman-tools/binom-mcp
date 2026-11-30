import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analysis import ReportService
from .api import ApiService
from .campaigns import CampaignService
from .client import BinomClient
from .configuration import ConfigurationService
from .errors import ConnectorError
from .operations import RenameService
from .private_objects import MAX_OBJECT, OBJECT_LIMITS, PrivateObjects, omit_private_integrity
from .profile_setup import (
    PORTABLE_COMMANDS,
    PUBLIC_COMMANDS,
    bind,
    configure,
    missing_status,
    offline_catalog,
)
from .reports import REPORT_TIME_BASES
from .security import ORIGIN, json_value, load_profile


def parser():
    p = argparse.ArgumentParser(description="Independent Binom API client. Credentials are never CLI arguments.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--profile", help="Path to the private profile JSON")
    commands = p.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("profile-init", help="Pin a local OpenAPI export and prepare a scoped HTTPS profile")
    setup.add_argument("--origin", required=True)
    setup.add_argument("--credential-file", type=Path, required=True)
    setup.add_argument("--schema-file", type=Path, required=True)
    setup.add_argument("--access", choices=["portable", "scoped"], default="portable" if ORIGIN is None else "scoped",
                       help="Full declared workflow or scoped reports only")
    setup.add_argument("--state-dir", type=Path)
    setup.add_argument("--ca-file", type=Path, help="Optional explicitly trusted local CA certificate")
    verify = commands.add_parser("profile-bind", help="Verify the selected tracker with one authorized identity read")
    verify.add_argument("--grant", required=True)
    verify.add_argument("--authorization-ref", required=True)
    verify.add_argument("--expect-tracker-id")
    add_workflow_commands(commands)
    local = commands.add_parser("status", help="Local status only, no provider request")
    local.add_argument("--grant")
    grant = commands.add_parser("grant", help="Persist a bounded authorization from an actual owner task")
    grant.add_argument("--id", required=True)
    grant.add_argument("--authorization-ref", required=True)
    grant.add_argument("--requests", type=int, default=30)
    grant.add_argument("--bytes", type=int, default=8_000_000)
    grant.add_argument("--seconds", type=int, default=3600)
    actions = ["read", "api_read", "api_write"] + (["rename"] if ORIGIN is not None else [])
    grant.add_argument("--action", action="append", choices=actions, required=True)
    grant.add_argument("--campaign-id", action="append", default=[])
    grant.add_argument("--allow-operation", action="append", default=[])
    grant.add_argument("--wide-read", action="append", default=[], metavar="OPERATION_ID",
                       help="Permit this named read without a bounded object selector")
    grant.add_argument("--read-target", action="append", default=[], metavar="OPERATION_ID=/API_PATH",
                       help="Permit this named read at the exact path relative to /public/api/v1")
    grant.add_argument("--approve-command", action="append", default=[], help="Prepared UUID:fingerprint")
    grant.add_argument("--contract-sha256", help="Known immutable declaration pin; default=current or original grant/commands")
    add_api_commands(commands)
    add_read_commands(commands)
    return p


def add_workflow_commands(commands):
    split = commands.add_parser("split", help="Finite read, prepare, execute and resume of campaign split branches")
    split.add_argument("--phase", choices=["view", "prepare", "run", "execute", "inspect", "resume"], default="run")
    split.add_argument("--input-file")
    split.add_argument("--job-id")
    split.add_argument("--fingerprint")
    split.add_argument("--grant", help="Task read grant for portable split view or prepare")
    chain = commands.add_parser("click-chain", help="Inspect saved or authorized Binom click routes and link parameters")
    chain.add_argument("--input-file", type=Path, required=True)
    lander = commands.add_parser("lander-check", help="Review an integrated lander and saved source configuration offline")
    lander.add_argument("--input-file", type=Path, required=True)
    lander.add_argument("--file", type=Path, help="Selected local index.html, index.php or ZIP. Omit with file_ref or DIRECT.")
    approve = commands.add_parser("approve-commands", help="Append prepared UUID:fingerprints in SAME task; no refill")
    approve.add_argument("--grant", required=True)
    approve.add_argument("--authorization-ref", required=True)
    approve.add_argument("--approve-command", action="append", required=True)
    for name in ("mark-prepare", "mark-read"):
        mark = commands.add_parser(name, help="Exact token mark scope with independent report readback")
        mark.add_argument("--grant", required=True)
        mark.add_argument("--input-file", required=True)
        if name == "mark-prepare":
            mark.add_argument("--command-id", required=True)
    completion = commands.add_parser("cost-reconcile", help="Offline async cost completion from original encrypted observations; no HTTP")
    completion.add_argument("--command-id", required=True)
    completion.add_argument("--evidence-file", required=True, help="Local structured evidence JSON, request IDs only")
    completion.add_argument("--apply", action="store_true", help="Record validated completion; default is dry-run")
    configuration = commands.add_parser("configuration-prepare", help="Prepare a verified configuration change")
    configuration.add_argument("--kind", choices=sorted(ConfigurationService.OPERATIONS), required=True)
    configuration.add_argument("--grant", required=True)
    configuration.add_argument("--command-id", required=True)
    configuration.add_argument("--input-file", type=Path, required=True)
    retry = commands.add_parser("rotation-retry", help="Retry a standalone rotation after confirmed non-effect")
    retry.add_argument("--command-id", required=True)
    retry.add_argument("--grant", required=True, help="Read grant for original tracker and rotation verification")
    retry.add_argument("--retry-grant", required=True, help="Exact approval for the original command fingerprint")
    retry.add_argument("--confirmation-file", type=Path, required=True)


def add_api_commands(commands):
    for name in ("api-catalog", "api-describe", "api-read", "api-prepare", "api-execute", "api-reconcile",
                 "api-command", "api-cancel", "campaign-prepare", "private-import", "private-export", "private-info"):
        if ORIGIN is None and name not in PORTABLE_COMMANDS:
            continue
        sub = commands.add_parser(name)
        if name in {"api-read", "api-execute", "api-reconcile", "campaign-prepare"}:
            sub.add_argument("--grant", required=True)
        if name in {"api-describe", "api-read", "api-prepare"}:
            sub.add_argument("--operation-id", required=True)
        if name in {"api-prepare", "api-execute", "api-reconcile", "api-command", "api-cancel", "campaign-prepare"}:
            sub.add_argument("--command-id", required=True)
        if name in {"api-read", "api-prepare", "campaign-prepare"}:
            sub.add_argument("--input-file", help="Local JSON request envelope; secret fields use private refs")
        if name == "campaign-prepare":
            sub.add_argument("--kind", choices=["create", "edit", "patch", "rename", "domain", "cost", "recalculate", "recalculate_batch"], required=True)
        if name == "api-catalog":
            sub.add_argument("--q", default="")
            sub.add_argument("--family")
            sub.add_argument("--effect")
            sub.add_argument("--limit", type=int, default=50)
            sub.add_argument("--offset", type=int, default=0)
        if name == "private-import":
            sub.add_argument("--source", required=True, help="Closed local source file, never a secret literal")
            sub.add_argument("--kind", choices=["file", "secret", "lander_input"], required=True)
            sub.add_argument("--content-type", default="application/octet-stream")
        if name in {"private-export", "private-info"}:
            sub.add_argument("--ref", required=True)


def add_read_commands(commands):
    for name in ["identity", "settings", "catalog", "campaign", "link", "source", "groupings",
                 "stats", "report", "prepare-rename", "commit-rename", "reconcile-rename"]:
        if ORIGIN is None and name not in PORTABLE_COMMANDS:
            continue
        sub = commands.add_parser(name)
        sub.add_argument("--grant", required=True)
        if name == "settings":
            sub.add_argument("--kind", choices=["role", "info", "stats_settings", "columns"], default="info")
        if name in {"campaign", "link", "source", "prepare-rename"}:
            sub.add_argument("--id", required=True)
        if name in {"prepare-rename", "commit-rename", "reconcile-rename"}:
            sub.add_argument("--operation", required=True)
        if name == "prepare-rename":
            sub.add_argument("--name", required=True)
        if name in {"catalog", "stats", "report"}:
            sub.add_argument("--limit", type=int, default=50)
            sub.add_argument("--offset", type=int, default=0)
        if name in {"report", "groupings"}:
            sub.add_argument("--campaign-id", action="append", required=True)
        if name in {"stats", "report"}:
            sub.add_argument("--date-from", required=True)
            sub.add_argument("--date-to", required=True)
            sub.add_argument("--timezone", required=True)
            sub.add_argument("--sort-column", default="clicks")
            sub.add_argument("--sort-type", choices=["asc", "desc"], default="desc")
        if name == "stats":
            sub.add_argument("--status", choices=["all", "active", "with_traffic", "deleted"], default="all")
        if name == "report":
            sub.add_argument("--grouping", action="append", required=True)
            sub.add_argument("--http-method", choices=["GET", "POST"], default="GET")
            sub.add_argument("--time-basis", choices=REPORT_TIME_BASES, help="POST only. Omit for the tracker setting.")
            sub.add_argument("--filter", action="append", default=[], help="Explicit report filter NAME=VALUE; repeatable")
    collect = commands.add_parser("collect-report", help="Explicit GET/POST bounded encrypted report collection")
    collect.add_argument("--grant", required=True)
    collect.add_argument("--collection", required=True)
    collect.add_argument("--campaign-id", action="append", required=True)
    collect.add_argument("--grouping", action="append", required=True)
    collect.add_argument("--date-from", required=True)
    collect.add_argument("--date-to", required=True)
    collect.add_argument("--timezone", required=True)
    collect.add_argument("--page-size", type=int, default=200)
    collect.add_argument("--max-pages", type=int, default=50)
    collect.add_argument("--max-rows", type=int, default=20000)
    collect.add_argument("--sort-column", default="clicks")
    collect.add_argument("--sort-type", choices=["asc", "desc"], default="desc")
    collect.add_argument("--resume", action="store_true")
    collect.add_argument("--http-method", choices=["GET", "POST"], default="GET")
    collect.add_argument("--time-basis", choices=REPORT_TIME_BASES, help="POST only. Omit for the tracker setting.")
    collect.add_argument("--filter", action="append", default=[], help="Explicit report filter NAME=VALUE; repeatable")
    find = commands.add_parser("find-reports", help="Find saved collections by exact scope; zero network")
    find.add_argument("--campaign-id", action="append", required=True)
    find.add_argument("--grouping", action="append", required=True)
    find.add_argument("--date-from", required=True)
    find.add_argument("--date-to", required=True)
    find.add_argument("--timezone", required=True)
    find.add_argument("--time-basis", choices=(*REPORT_TIME_BASES, "tracker_default"))
    find.add_argument("--filter", action="append", default=[], help="Explicit report filter NAME=VALUE; repeatable")
    find.add_argument("--limit", type=int, default=5)
    export = commands.add_parser("export-report", help="Export a complete saved collection to local CSV; zero network")
    export.add_argument("--collection", required=True)
    read = commands.add_parser("read-report", help="Read/filter one complete local collection; zero network")
    read.add_argument("--collection", required=True)
    read.add_argument("--summary-file", type=Path, help="Group saved leaf rows before filtering their sums")
    read.add_argument("--where", action="append", default=[], help="Exact grouping=label; repeatable")
    read.add_argument("--level", type=int)
    read.add_argument("--limit", type=int, default=50)
    read.add_argument("--offset", type=int, default=0)
    read.add_argument("--sort-column", default="clicks")
    read.add_argument("--sort-type", choices=["asc", "desc"], default="desc")


def invoke(args):
    name = args.command
    if name in {"api-catalog", "api-describe"}:
        catalog = offline_catalog(args.profile)
        if name == "api-catalog":
            return catalog.list(q=args.q, family=args.family, effect=args.effect, limit=args.limit, offset=args.offset)
        return catalog.describe(args.operation_id)
    if name == "profile-init":
        return configure(args)
    if name == "profile-bind":
        return bind(args)
    profile = (load_profile(args.profile, optional=True) if name == "status" and args.grant is None
               else load_profile(args.profile))
    if profile is None:
        from .mcp_server import build

        return missing_status(build(args.profile).registered_tool_count())
    c = BinomClient(profile)
    external_commands = PORTABLE_COMMANDS if profile.portable else PUBLIC_COMMANDS
    if not profile.legacy and name not in external_commands:
        raise ConnectorError("scoped_grant_read_only")
    if name == "click-chain":
        from .click_chain import inspect

        if args.input_file.stat().st_size > MAX_OBJECT:
            raise ConnectorError("api_input_size_limit")
        return inspect(c, json_value(args.input_file.read_bytes()))
    if name == "lander-check":
        from .lander_check import LanderCheckService, bounded_file

        body = bounded_file(args.input_file, MAX_OBJECT)
        if len(body) > MAX_OBJECT:
            raise ConnectorError("api_input_size_limit")
        return LanderCheckService(c).inspect(json_value(body), local_file=args.file)
    if name == "split":
        from .splits import SplitService

        spec = None
        if args.input_file:
            path = Path(args.input_file)
            if path.stat().st_size > MAX_OBJECT:
                raise ConnectorError("api_input_size_limit")
            spec = json_value(path.read_bytes())
        return SplitService(c).dispatch(args.phase, spec=spec, job_id=args.job_id, fingerprint=args.fingerprint,
                                        read_grant_id=args.grant)
    if name == "configuration-prepare":
        from .lander_check import bounded_file

        spec = json_value(bounded_file(args.input_file, MAX_OBJECT))
        return ConfigurationService(c).prepare(args.grant, args.command_id, args.kind, spec)
    if name in {"mark-prepare", "mark-read"}:
        from .marks import Marks
        path = Path(args.input_file)
        if path.stat().st_size > MAX_OBJECT:
            raise ConnectorError("api_input_size_limit")
        target = json_value(path.read_bytes())
        return Marks(c).prepare(args.grant, args.command_id, target) if name == "mark-prepare" else Marks(c).read(args.grant, target)
    if name == "cost-reconcile":
        path = Path(args.evidence_file)
        if path.stat().st_size > MAX_OBJECT:
            raise ConnectorError("api_input_size_limit")
        return ApiService(c).reconcile_cost(args.command_id, json_value(path.read_bytes()), apply=args.apply)
    if name == "rotation-retry":
        path = args.confirmation_file
        if path.stat().st_size > MAX_OBJECT:
            raise ConnectorError("api_input_size_limit")
        return ApiService(c).retry_rotation(
            args.grant, args.retry_grant, args.command_id, json_value(path.read_bytes())
        )
    if name in {"api-read", "api-prepare", "campaign-prepare"}:
        payload = {}
        if args.input_file:
            path = Path(args.input_file)
            if path.stat().st_size > MAX_OBJECT:
                raise ConnectorError("api_input_size_limit")
            payload = json_value(path.read_bytes())
        if not isinstance(payload, dict):
            raise ConnectorError("api_input_envelope_invalid")
        if name == "campaign-prepare":
            if not set(payload) <= {"campaign_ids", "changes", "payload"}:
                raise ConnectorError("api_input_envelope_invalid")
            return CampaignService(c).prepare(args.grant, args.command_id, args.kind, **payload)
        if not set(payload) <= {"path_parameters", "query", "body", "files"}:
            raise ConnectorError("api_input_envelope_invalid")
        api = ApiService(c)
        return api.read(args.grant, args.operation_id, **payload) if name == "api-read" else api.prepare(
            args.command_id, args.operation_id, **payload)
    if name in {"api-execute", "api-reconcile", "api-command", "api-cancel"}:
        api = ApiService(c)
        method = {"api-execute": "execute", "api-reconcile": "reconcile", "api-command": "inspect", "api-cancel": "cancel"}[name]
        params = [args.grant, args.command_id] if name in {"api-execute", "api-reconcile"} else [args.command_id]
        return getattr(api, method)(*params)
    if name == "private-import":
        path = Path(args.source)
        maximum = OBJECT_LIMITS[args.kind]
        if path.stat().st_size > maximum:
            raise ConnectorError("private_object_invalid")
        with path.open("rb") as stream:
            body = stream.read(maximum + 1)
        with c.state.session():
            return PrivateObjects(c).put(body, kind=args.kind, filename=path.name, content_type=args.content_type)
    if name in {"private-export", "private-info"}:
        with c.state.session():
            return getattr(PrivateObjects(c), "export" if name == "private-export" else "metadata")(args.ref)
    if name == "collect-report":
        kwargs = {k: getattr(args, k) for k in ["date_from", "date_to", "timezone", "page_size",
                    "max_pages", "max_rows", "sort_column", "sort_type", "resume", "http_method", "time_basis"]}
        kwargs["filters"] = report_filters(args.filter)
        return ReportService(c).collect(args.grant, args.collection, args.campaign_id, args.grouping, **kwargs)
    if name == "find-reports":
        return ReportService(c).find(args.campaign_id, args.grouping, date_from=args.date_from,
                                     date_to=args.date_to, timezone=args.timezone, time_basis=args.time_basis,
                                     filters=report_filters(args.filter), limit=args.limit)
    if name == "export-report":
        from .report_export import export_report

        return export_report(ReportService(c), args.collection)
    if name == "read-report":
        where = {}
        for condition in args.where:
            if "=" not in condition:
                raise ConnectorError("invalid_report_filter")
            key, value = condition.split("=", 1)
            if key in where:
                raise ConnectorError("invalid_report_filter")
            where[key] = value
        summary = json_value(args.summary_file.read_bytes()) if args.summary_file is not None else None
        if args.summary_file is not None and not isinstance(summary, dict):
            raise ConnectorError("report_summary_spec_invalid")
        return ReportService(c).read(args.collection, where=where, level=args.level, limit=args.limit,
                        offset=args.offset, sort_column=args.sort_column, sort_type=args.sort_type, summary=summary)
    if name == "status":
        return c.status(args.grant)
    if name in {"grant", "approve-commands"}:
        approved = {}
        for value in args.approve_command:
            if value.count(":") != 1:
                raise ConnectorError("invalid_command_approval")
            key, fp = value.split(":")
            if key in approved:
                raise ConnectorError("invalid_command_approval")
            approved[key] = fp
        if name == "approve-commands":
            c.state.approve_commands(args.grant, authorization_ref=args.authorization_ref, commands=approved)
            return c.status(args.grant)
        targets = [value.split("=", 1) for value in args.read_target]
        if any(len(value) != 2 for value in targets):
            raise ConnectorError("grant_read_target_invalid")
        g = c.state.create_grant(args.id, authorization_ref=args.authorization_ref,
                                  max_requests=args.requests, max_bytes=args.bytes, ttl_seconds=args.seconds,
                                  actions=args.action, campaign_ids=args.campaign_id,
                                  operation_ids=args.allow_operation, commands=approved,
                                  contract_sha256=args.contract_sha256, wide_reads=args.wide_read,
                                  read_targets=targets, owner_approval=True)
        return c.status(g["id"])
    if name == "identity":
        return c.identity(args.grant)
    if name == "settings":
        return c.settings(args.grant, args.kind)
    if name == "catalog":
        return c.campaign_catalog(args.grant, limit=args.limit, offset=args.offset)
    if name in {"campaign", "link", "source"}:
        method = {"campaign": c.get_campaign, "link": c.campaign_link, "source": c.traffic_source}[name]
        return method(args.grant, args.id)
    if name == "groupings":
        return c.groupings(args.grant, args.campaign_id)
    if name in {"stats", "report"}:
        kwargs = {k: getattr(args, k) for k in ["date_from", "date_to", "timezone", "limit", "offset",
                                               "sort_column", "sort_type"]}
        if name == "stats":
            return c.campaign_stats(args.grant, status=args.status, **kwargs)
        return c.campaign_report(args.grant, args.campaign_id, args.grouping,
                                 http_method=args.http_method, time_basis=args.time_basis,
                                 filters=report_filters(args.filter), **kwargs)
    service = RenameService(c)
    if name == "prepare-rename":
        return service.prepare(args.grant, args.operation, args.id, args.name)
    if name == "commit-rename":
        return service.commit(args.grant, args.operation)
    if name == "reconcile-rename":
        return service.reconcile(args.grant, args.operation)
    raise ConnectorError("unsupported_command")


def report_filters(values):
    result = {}
    for item in values:
        if "=" not in item:
            raise ConnectorError("invalid_report_filters")
        key, value = item.split("=", 1)
        if key in result:
            raise ConnectorError("invalid_report_filters")
        result[key] = value
    return result or None


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = parser().parse_args()
    try:
        result = invoke(args)
        code = 2 if args.command == "split" and result.get("state") == "partial" else 0
    except ConnectorError as exc:
        result, code = exc.as_dict(), 2
    except (OSError, ValueError, TypeError):
        result, code = {"error": {"code": "local_configuration_error"}}, 2
    except KeyboardInterrupt:
        result, code = {"error": {"code": "interrupted; reconcile pending mutations"}}, 130
    except Exception:
        result, code = {"error": {"code": "internal_error; inspect operation state before any write"}}, 2
    print(json.dumps(omit_private_integrity(result), ensure_ascii=False))
    sys.exit(code)


if __name__ == "__main__":
    main()
