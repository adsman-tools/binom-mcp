"""Local profile setup and one authorized identity read for binding."""

import os
from pathlib import Path

from . import __version__
from .catalog import ApiCatalog
from .client import GUIDE_RESOURCE, BinomClient
from .codec import json_bytes
from .errors import ConnectorError
from .portable_catalog import PortableCatalog
from .scoped_catalog import ScopedCatalog, document_from_file
from .security import (
    ORIGIN,
    PRIVATE,
    credential_key,
    https_origin,
    json_value,
    key_digest,
    load_profile,
    operation_id,
)
from .state import atomic_json

PUBLIC_COMMANDS = frozenset({
    "status", "profile-init", "profile-bind", "grant", "identity",
    "api-catalog", "api-describe", "api-read", "report", "collect-report", "find-reports", "read-report", "export-report", "private-info",
})
PUBLIC_TOOLS = frozenset({
    "binom_connection_status", "binom_identity", "binom_api_catalog", "binom_api_describe", "binom_api_read",
    "binom_campaign_report", "binom_collect_campaign_report", "binom_find_collected_reports", "binom_read_collected_report",
    "binom_private_object_metadata",
})
PORTABLE_COMMANDS = PUBLIC_COMMANDS | {
    "api-prepare", "api-execute", "api-reconcile", "api-command", "api-cancel", "campaign-prepare",
    "approve-commands", "split", "click-chain", "lander-check", "mark-prepare", "mark-read",
    "configuration-prepare", "cost-reconcile", "rotation-retry", "private-import", "private-export",
    "settings", "catalog", "campaign", "link", "source", "groupings", "stats",
}
PORTABLE_TOOLS = PUBLIC_TOOLS | {
    "binom_prepare_api_command", "binom_execute_api_command", "binom_reconcile_api_command",
    "binom_api_command_status", "binom_cancel_api_command", "binom_prepare_campaign_change",
    "binom_prepare_configuration_change", "binom_prepare_report_mark", "binom_read_report_mark",
    "binom_reconcile_cost_completion", "binom_split", "binom_click_chain", "binom_lander_check",
    "binom_settings", "binom_campaign_catalog", "binom_get_campaign", "binom_campaign_link",
    "binom_traffic_source", "binom_groupings", "binom_campaign_stats",
}


def selected_profile(path):
    return Path(path or PRIVATE / "profile.json").resolve()


def missing_status(tool_count):
    return {"version": __version__, "profile_state": "profile_unavailable", "credential_state": "unconfigured",
            "binding_state": "tracker_binding_required", "contract": {"state": "schema_required"},
            "provider_requests": 0, "mcp_tools": tool_count, "documentation": GUIDE_RESOURCE}


def offline_catalog(path):
    profile = load_profile(path, optional=True)
    if profile is not None:
        return BinomClient(profile).catalog()
    return PortableCatalog() if ORIGIN is None else ApiCatalog()


def configure(args):
    profile = selected_profile(args.profile)
    if profile.exists():
        raise ConnectorError("profile_already_exists")
    origin = https_origin(args.origin)
    secret = Path(args.credential_file).resolve()
    schema = Path(args.schema_file).resolve()
    if profile in (secret, schema) or secret == schema:
        raise ConnectorError("profile_paths_overlap")
    document, schema_sha256 = document_from_file(schema)
    kind = PortableCatalog if args.access == "portable" else ScopedCatalog
    catalog = kind(document, schema_sha256)
    data = {"origin": origin, "access": args.access, "credential_file": str(secret),
            "state_dir": str(Path(args.state_dir).resolve() if args.state_dir else profile.parent / "state"),
            "credential_sha256": key_digest(credential_key(secret, origin)), "tracker_id": None,
            "schema_file": str(schema), "schema_sha256": schema_sha256}
    if args.ca_file:
        data["ca_file"] = str(Path(args.ca_file).resolve())
    profile.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        # Exclusive creation prevents concurrent setup from replacing a trusted profile.
        with profile.open("xb") as stream:
            os.chmod(profile, 0o600)
            stream.write(json_bytes(data) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise ConnectorError("profile_already_exists") from None
    return {"profile_state": "configured", "binding_state": "tracker_binding_required",
            "contract_sha256": catalog.sha256, "provider_requests": 0}


def bind(args):
    path = selected_profile(args.profile)
    client = BinomClient(load_profile(path))
    if client.profile.legacy:
        raise ConnectorError("scoped_profile_required")
    expected = operation_id(args.expect_tracker_id) if args.expect_tracker_id else None
    if client.profile.tracker_id:
        if expected and expected != client.profile.tracker_id:
            raise ConnectorError("tracker_identity_mismatch")
        return {"tracker_id": client.profile.tracker_id, "binding_state": "bound", "provider_requests": 0}
    original = json_value(path.read_bytes())
    client.state.create_grant(
        args.grant, authorization_ref=args.authorization_ref, max_requests=1,
        max_bytes=16384, ttl_seconds=600, actions=("read",),
    )
    observation = client.identity(args.grant)
    tracker_id = observation["data"]["tracker_id"]
    if expected and expected != tracker_id:
        raise ConnectorError("tracker_identity_mismatch")
    if load_profile(path) != client.profile or json_value(path.read_bytes()) != original:
        raise ConnectorError("profile_changed_during_binding")
    client.secrets.read()
    atomic_json(path, original | {"tracker_id": tracker_id})
    return {"tracker_id": tracker_id, "binding_state": "bound", "observed_at": observation["fetched_at"],
            "provider_requests": 1}
