"""Same-window cost sends with one identity and full campaign preflight per wave."""

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from threading import Lock

from .api import ApiService, guard_unresolved
from .campaigns import MAX_CAMPAIGNS, fetch
from .client import MAX_RESPONSE
from .cost_completion import observation, require
from .costs import COST_OPERATIONS
from .errors import ConnectorError
from .state import digest, now

CONFIGURATION_READ_WORKERS = 3


def scoped_reads(api, session, grant, ids, workers, read):
    """Parallelism is limited to sealed or requested GET campaign configurations."""
    require(
        type(workers) is int and 1 <= workers <= CONFIGURATION_READ_WORKERS,
        "cost_configuration_workers_invalid",
    )
    scope = session.grant(grant, "api_read")
    require(scope.get("contract_sha256") == api.catalog.sha256, "api_contract_grant_mismatch")
    require("get_v1_campaign_get" in scope["operation_ids"], "api_verification_scope_required")
    require(scope["remaining_requests"] >= len(ids), "insufficient_cost_configuration_requests")
    if workers > 1:
        require(set(ids) <= set(scope["campaign_ids"]), "cost_configuration_scope_mismatch")
    if workers == 1 or len(ids) <= 1 or api.client.http.client is None:
        return {cid: read(cid) for cid in ids}
    # The first authenticated observation can create the local encryption key.
    api.client.state.cipher()
    output, offset = {}, 0
    # The owning SDK session holds the interprocess dispatcher. Only the wire reads
    # overlap. Each reservation and settlement still serializes its durable save.
    session.configuration_read_lock = Lock()
    try:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="binom-cost-config") as pool:
            while offset < len(ids):
                width = min(workers, max(1, scope["remaining_bytes"] // MAX_RESPONSE))
                subset = ids[offset : offset + width]
                jobs = {cid: pool.submit(copy_context().run, read, cid) for cid in subset}
                for cid, job in jobs.items():
                    output[cid] = job.result()
                offset += len(subset)
    finally:
        del session.configuration_read_lock
    return output


def configuration_binding(value, cid):
    require(
        isinstance(value, dict) and str(value.get("id")) == cid
        and type(value.get("trafficSourceId")) is int and value["trafficSourceId"] > 0
        and isinstance(value.get("key"), str) and bool(value["key"]),
        "cost_campaign_binding_incomplete",
    )
    return {name: value[name] for name in ("trafficSourceId", "key")}


def configuration_observation(api, session, cid, receipt):
    query = api._request("get_v1_campaign_get", path_parameters={"id": cid})
    _, _, _, value = observation(
        api, session, receipt["request_id"], path="get_v1_campaign_get", query_hash=digest(query.original),
    )
    require(isinstance(value, dict) and str(value.get("id")) == cid, "campaign_identity_mismatch")
    return value


def configuration_verification(api, ids, receipts, binding_receipts=None):
    """Bind the sealed cost intent to authenticated, already captured configuration."""
    bindings_from = {} if binding_receipts is None else binding_receipts
    require(
        isinstance(receipts, dict) and isinstance(bindings_from, dict)
        and not receipts.keys() & bindings_from.keys()
        and receipts.keys() | bindings_from.keys() == set(ids),
        "cost_configuration_scope_mismatch",
    )
    before, bindings = {}, {}
    with api.client.state.session() as session:
        for cid, receipt in receipts.items():
            before[cid] = configuration_observation(api, session, cid, receipt)
        for cid, receipt in bindings_from.items():
            value = configuration_observation(api, session, cid, receipt)
            bindings[cid] = configuration_binding(value, cid)
    verified = {"kind": "cost_recalculation", "before": before, "configuration_receipts": receipts}
    if bindings:
        verified.update(configuration_bindings=bindings, binding_receipts=bindings_from)
    return verified


class CostService:
    def __init__(self, client):
        self.api = ApiService(client)

    def read_configurations(self, grant_id, campaign_ids, *, workers=1):
        """Read and authenticate the full DTO for each selected campaign."""
        ids = list(campaign_ids)
        require(
            0 < len(ids) <= MAX_CAMPAIGNS
            and all(
                isinstance(cid, str)
                and cid.isascii()
                and cid.isdecimal()
                and len(cid) <= 128
                and cid[0] != "0"
                for cid in ids
            )
            and len(set(ids)) == len(ids),
            "cost_configuration_scope_mismatch",
        )
        api = self.api.for_contract(grant_id=grant_id)
        with api.client.state.session() as session:
            scope = session.grant(grant_id, "api_read")
            require(set(ids) <= set(scope["campaign_ids"]), "cost_configuration_scope_mismatch")

            def read(cid):
                request = api._request("get_v1_campaign_get", path_parameters={"id": cid})
                receipt, secret = api.client.declared(session, grant_id, request)
                return api._output(request, receipt, secret)

            return scoped_reads(api, session, grant_id, ids, workers, read)

    def execute_wave(self, grant_id, command_ids, *, before_request=None, configuration_workers=1):
        """Submit distinct campaigns in one exact window. Every write keeps its UUID."""
        require(
            isinstance(command_ids, list) and command_ids and len(command_ids) == len(set(command_ids)),
            "cost_wave_commands_invalid",
        )
        check = before_request or (lambda: None)
        api = self.api.for_contract(command_id=command_ids[0])
        with api.client.state.session() as session:
            grant = session.grant(grant_id, "api_write")
            read = session.grant(grant_id, "api_read")
            require(grant.get("contract_sha256") == api.catalog.sha256, "api_contract_grant_mismatch")
            require(
                {"get_v1_license_tracker_id", "get_v1_campaign_get"} <= set(read.get("operation_ids", [])),
                "api_verification_scope_required",
            )
            guard_unresolved(session)
            commands, before, bindings, windows = [], {}, {}, set()
            for key in command_ids:
                op, intent = api._load(session, key)
                require(op["state"] == "prepared", "operation_requires_reconciliation")
                require(
                    grant.get("commands", {}).get(key) == op["fingerprint"], "api_command_approval_mismatch"
                )
                spec = intent.get("verification", {})
                require(
                    op["operation_id"] in COST_OPERATIONS and spec.get("kind") == "cost_recalculation",
                    "cost_wave_preflight_required",
                )
                targets = api.cost_targets(session, op)
                ids = {target["campaign_id"] for target in targets}
                current_bindings = spec.get("configuration_bindings", {})
                require(
                    ids == spec["before"].keys() | current_bindings.keys()
                    and not spec["before"].keys() & current_bindings.keys()
                    and not ids.intersection(before.keys() | bindings.keys()),
                    "cost_wave_campaign_scope_mismatch",
                )
                for target in targets:
                    require(
                        all(target.get(k) for k in ("date_from", "date_to", "timezone")),
                        "cost_wave_exact_window_required",
                    )
                    windows.add((target["date_from"], target["date_to"], target["timezone"]))
                api._pending_cost_guard(session, targets, except_id=key)
                before.update(spec["before"])
                bindings.update(current_bindings)
                commands.append((op, intent))
            ids = list(before.keys()) + list(bindings.keys())
            require(len(windows) == 1 and len(ids) <= MAX_CAMPAIGNS, "cost_wave_window_mismatch")
            require(
                grant["remaining_requests"] >= 1 + len(ids) + len(commands)
                and grant["remaining_bytes"] > 0,
                "insufficient_write_verification_budget",
            )
            check()
            identity = api._identity(session, grant_id)

            def read(cid):
                check()
                configurations = {}
                actual = fetch(api, session, grant_id, cid, readbacks=configurations)
                return actual, configurations[cid]

            configurations, hashes = {}, {}
            if configuration_workers == 1:
                fresh = ((cid, read(cid)) for cid in ids)
            else:
                fresh = scoped_reads(api, session, grant_id, ids, configuration_workers, read).items()
            for cid, (actual, receipt) in fresh:
                configurations[cid] = receipt
                hashes[cid] = digest(actual)
                matches = (
                    hashes[cid] == digest(before[cid]) if cid in before
                    else configuration_binding(actual, cid) == bindings[cid]
                )
                if not matches:
                    for op, intent in commands:
                        spec = intent["verification"]
                        if cid in spec["before"] or cid in spec.get("configuration_bindings", {}):
                            op.update(state="conflict", error_code="cost_campaign_configuration_changed")
                    session.save()
                    raise ConnectorError("cost_campaign_configuration_changed")
            evidence = {
                "identity": identity,
                "configurations": configurations,
                "configuration_sha256": hashes,
                "checked_at": now().isoformat(),
            }
            for op, _ in commands:
                op["cost_preflight"] = evidence
            session.save()
            results = []
            for op, intent in commands:
                check()
                guard_unresolved(session, except_id=op["id"])
                api._pending_cost_guard(session, api.cost_targets(session, op), except_id=op["id"])
                result = api._send(session, grant_id, op, intent)
                results.append(result)
                acknowledgement = result.get("receipt", {}).get("data", {})
                require(
                    not isinstance(acknowledgement, dict)
                    or not any(
                        acknowledgement.get(key)
                        for key in ("failed", "errors", "rejected", "partial", "error")
                    ),
                    "cost_partial_acknowledgement_unresolved",
                )
            return results
