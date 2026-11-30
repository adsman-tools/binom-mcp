"""Reconcile a standalone Rotation against its sealed Create request."""

from .campaigns import equivalent, project, rotation_comparison
from .domains import require
from .security import json_value
from .state import digest

CREATE = "post_v1_rotation_create"
LIST = "get_v1_rotation_list_filtered"
DETAIL = "get_v1_rotation_get"
ATTACHED = "get_v1_campaign_by_rotation_list"
IDENTITY = "get_v1_license_tracker_id"
PAGE_SIZE = 100


def standalone(op, intent):
    body = intent["request"].get("body")
    return (
        op["operation_id"] == CREATE
        and isinstance(body, dict)
        and body.get("campaignIds") == []
        and isinstance(body.get("name"), str)
        and bool(body["name"].strip())
        and isinstance(body.get("defaultPaths"), list)
        and bool(body["defaultPaths"])
        and isinstance(body.get("rules"), list)
    )


def attempts(api, session, op, intent):
    records = [row for row in session.data["requests"] if row.get("command_id") == op["id"]]
    retry = op.get("rotation_retry")
    require(len(records) <= (2 if retry else 1), "rotation_dispatch_history_ambiguous")
    for row in records:
        grant = session.data["grants"].get(row.get("grant_id"), {})
        require(
            row.get("path") == CREATE and row.get("method") == "POST"
            and row.get("query_hash") == digest(intent["request"])
            and grant.get("binding") == api.client.state.binding
            and grant.get("commands", {}).get(op["id"]) == op["fingerprint"],
            "rotation_dispatch_binding_mismatch",
        )
    if retry:
        require(
            records and records[0]["id"] == retry["original_dispatch_id"]
            and records[0]["grant_id"] == retry["original_grant_id"]
            and (len(records) == 1 or records[1]["grant_id"] == retry["retry_grant_id"]),
            "rotation_dispatch_binding_mismatch",
        )
    elif records:
        require(records[0]["grant_id"] == op.get("grant_id"), "rotation_dispatch_binding_mismatch")
    return records


def read(api, session, grant, operation, **params):
    receipt, _ = api.client.declared(session, grant, api._request(operation, **params))
    return json_value(receipt["body"]), receipt["request_id"]


def inventory(api, session, grant, name):
    seen, matches, references = set(), [], []
    while True:
        rows, receipt = read(
            api, session, grant, LIST, query={"status": "all", "limit": PAGE_SIZE, "offset": len(seen)}
        )
        require(isinstance(rows, list) and len(rows) <= PAGE_SIZE, "rotation_catalog_incomplete")
        references.append(receipt)
        for row in rows:
            require(
                isinstance(row, dict) and isinstance(row.get("name"), str)
                and type(row.get("id")) is int and row["id"] > 0,
                "rotation_catalog_shape",
            )
            key = str(row["id"])
            require(key not in seen, "rotation_catalog_duplicate")
            seen.add(key)
            if row["name"].strip().casefold() == name.strip().casefold():
                matches.append(key)
        if len(rows) < PAGE_SIZE:
            return {"list_request_ids": references, "row_count": len(seen), "matching_ids": matches}


def match(api, session, grant, intent, rotation_id):
    actual, detail_id = read(api, session, grant, DETAIL, path_parameters={"id": rotation_id})
    expected = intent["request"]["body"]
    require(isinstance(actual, dict), "rotation_readback_shape")
    require("id" not in actual or str(actual["id"]) == rotation_id, "rotation_readback_id_mismatch")
    require(actual.get("campaigns") == [], "rotation_readback_campaigns_mismatch")
    checked = {key: value for key, value in actual.items() if key in expected and key != "campaignIds"}
    checked["campaignIds"] = []
    schema = api.catalog.describe(CREATE)["request_body"]["content"]["application/json"]["schema"]
    seen, wanted = rotation_comparison(project(api.catalog, checked, schema), expected)
    require(equivalent(seen, wanted), "rotation_readback_payload_mismatch")
    attached, attached_id = read(api, session, grant, ATTACHED, path_parameters={"rotationId": rotation_id})
    require(attached == [], "rotation_readback_campaigns_mismatch")
    return {"rotation_id": rotation_id, "detail_request_id": detail_id, "attachments_request_id": attached_id,
            "campaign_count": 0}


def observe(api, session, grant, op, intent, identity):
    records = attempts(api, session, op, intent)
    if records and "receipt" not in op:
        active = records[-1]
        if not op.get("rotation_retry") or len(records) == 2:
            api._recover_receipt(session, op, intent, dispatch_id=active["id"])
    if op["state"] == "acknowledged_unverified":
        op["state"] = "unresolved"
        session.save()
    evidence = inventory(api, session, grant, intent["request"]["body"]["name"])
    evidence["tracker_identity_request_id"] = identity["request_id"]
    evidence["dispatch_ids"] = [row["id"] for row in records]
    ids = evidence["matching_ids"]
    if len(ids) != 1:
        evidence["state"] = "absent_at_readback" if not ids else "ambiguous"
        op.update(state="unresolved", rotation_recovery=evidence)
    else:
        op.update(state="unresolved", rotation_recovery=evidence | {"state": "checking_match"})
        session.save()
        if "receipt" in op:
            ack = op["receipt"]
            require(
                ack.get("http_status") == 201 and str(ack.get("data", {}).get("id")) == ids[0],
                "rotation_ack_readback_mismatch",
            )
        evidence.update(match(api, session, grant, intent, ids[0]))
        op.update(
            state="succeeded", rotation_recovery=evidence | {"state": "verified"},
            verification_result={"kind": "standalone_rotation", "matches": True, **evidence},
        )
    session.save()
    return api._view(op, intent)


def retry_once(api, session, read_grant, release_grant, op, intent, confirmation):
    from .api import UNKNOWN, guard_unresolved

    require(standalone(op, intent) and op["state"] in UNKNOWN, "rotation_original_unresolved_required")
    require("rotation_retry" not in op, "rotation_retry_already_reserved")
    records = attempts(api, session, op, intent)
    require(len(records) == 1 and "receipt" not in op, "rotation_original_dispatch_required")
    first = records[0]
    require(
        isinstance(confirmation, dict)
        and set(confirmation) == {"dispatch_id", "fingerprint", "outcome", "confirmation_ref"}
        and confirmation["dispatch_id"] == first["id"]
        and confirmation["fingerprint"] == op["fingerprint"]
        and confirmation["outcome"] == "not_applied"
        and isinstance(confirmation["confirmation_ref"], str)
        and bool(confirmation["confirmation_ref"].strip()),
        "rotation_original_non_effect_confirmation_required",
    )
    require(not 200 <= (first.get("http_status") or 0) < 300, "rotation_original_acknowledged")
    read_scope = session.grant(read_grant, "api_read")
    release = session.grant(release_grant, "api_write")
    session.grant(release_grant, "api_read")
    require(
        read_scope.get("contract_sha256") == release.get("contract_sha256") == api.catalog.sha256
        and {IDENTITY, LIST, DETAIL, ATTACHED} <= set(read_scope["operation_ids"])
        and IDENTITY in release["operation_ids"]
        and release["commands"] == {op["id"]: op["fingerprint"]}
        and release_grant != first["grant_id"],
        "rotation_retry_grant_scope_mismatch",
    )
    identity = api._identity(session, read_grant)
    result = observe(api, session, read_grant, op, intent, identity)
    if result["state"] == "succeeded":
        return result
    proof = op["rotation_recovery"]
    require(proof["state"] == "absent_at_readback" and "receipt" not in op, "rotation_retry_absence_unconfirmed")
    require(
        release["remaining_requests"] >= 2 and release["remaining_bytes"] > 0
        and read_scope["remaining_requests"] >= len(proof["list_request_ids"]) + 3
        and read_scope["remaining_bytes"] > 0,
        "rotation_retry_verification_budget_insufficient",
    )
    guard_unresolved(session, except_id=op["id"])
    api._pending_cost_guard(session, api.cost_targets(session, op), except_id=op["id"])
    api._identity(session, release_grant)
    op["rotation_retry"] = {
        "original_dispatch_id": first["id"], "original_grant_id": first["grant_id"],
        "original_sent_at": op["sent_at"], "retry_grant_id": release_grant,
        "confirmation": confirmation, "pre_retry_readback": proof,
    }
    session.save()
    api._send(session, release_grant, op, intent)
    return observe(api, session, read_grant, op, intent, identity)
