"""Exact readback for Binom rotation edits and addressed Protect settings."""

import base64

from ._deployment import LEGACY_PROTECT_EXPORTS, PROTECT_ABSENCE_BODY
from .campaigns import equivalent, project, rotation_comparison
from .domains import require
from .errors import ConnectorError
from .rotation_recovery import ATTACHED, DETAIL
from .security import json_value
from .state import digest

EDIT = "put_v1_rotation_edit"
PROTECT = "get_v1_binom_protect_settings_get"
PROTECT_MASS = "post_v1_binom_protect_settings_mass_upsert"
LICENSE = "get_v1_binom_protect_license_get"
PROTECT_FIELDS = frozenset({"isProxyVpnDetectionActive", "isBotDetectionActive"})


def __getattr__(name):
    # The working distribution can retain compatibility imports for its callers.
    try:
        return LEGACY_PROTECT_EXPORTS[name]
    except KeyError:
        raise AttributeError(name) from None


def row_ids(rows):
    require(isinstance(rows, list), "rotation_campaign_bindings_unavailable")
    ids = [row.get("id") for row in rows if isinstance(row, dict)]
    require(len(ids) == len(rows) and len(set(ids)) == len(ids)
            and all(type(key) is int and key > 0 for key in ids), "rotation_campaign_bindings_invalid")
    return sorted(ids)


def route_offers(rotation):
    for path in rotation.get("defaultPaths", []):
        yield from path["offers"]
    for rule in rotation["rules"]:
        for path in rule["paths"]:
            yield from path["offers"]


def rotation_snapshot(catalog, obj, cid, children=None):
    require(isinstance(obj, dict) and type(obj.get("id")) is int and str(obj["id"]) == cid
            and {"groupUuid", "name", "defaultPaths", "rules", "campaigns"} <= obj.keys(),
            "rotation_snapshot_incomplete")
    require(isinstance(obj["defaultPaths"], list) and isinstance(obj["rules"], list),
            "rotation_snapshot_incomplete")
    ids = row_ids(obj["campaigns"])
    rule_ids = [row["id"] for row in obj["rules"]]
    paths = [*obj["defaultPaths"], *(path for rule in obj["rules"] for path in rule["paths"])]
    require(len(set(rule_ids)) == len(rule_ids) and all(type(key) is int and key > 0 for key in rule_ids)
            and all(type(path.get("id")) is int and path["id"] > 0 for path in paths)
            and len({path["id"] for path in paths}) == len(paths), "rotation_identity_ambiguous")
    displayed = {}
    for rule in obj["rules"]:
        for criterion in rule["criteria"]:
            if criterion["type"] == "traffic_source":
                names = criterion.get("valueNames")
                require(isinstance(names, dict) and all(
                    isinstance(value, str) and value and str(value_id).isdecimal()
                    for value_id, value in names.items()
                ) and set(criterion["values"]) <= names.keys(), "rotation_traffic_source_names_unverified")
                require(str(rule["id"]) not in displayed, "rotation_traffic_source_criteria_ambiguous")
                displayed[str(rule["id"])] = {key: names[key] for key in criterion["values"]}
    for offer in route_offers(obj):
        child = offer.get("campaignId")
        if child and children is not None:
            require(str(child) in children and offer.get("name") == children[str(child)],
                    "rotation_child_display_name_mismatch")
    schema = catalog.describe(EDIT)["request_body"]["content"]["application/json"]["schema"]
    wire = project(catalog, obj, schema) | {"campaignIds": ids}
    return {"wire": wire, "traffic_source_names": displayed, "campaign_ids": ids}


def observed_read(api, session, grant, operation, **params):
    request = api._request(operation, **params)
    received, _ = api.client.declared(session, grant, request)
    return json_value(received["body"]), {"request_id": received["request_id"],
        "result_ref": api.objects.put(received["body"], kind="result", content_type=received["content_type"])}


def exact_absence(api, session, grant, request, record):
    from .security import ORIGIN

    if (PROTECT_ABSENCE_BODY is None or not api.client.profile.legacy or ORIGIN is None
            or api.client.profile.origin != ORIGIN
            or record.get("http_status") != 404 or record.get("state") != "received"
            or record.get("grant_id") != grant or record.get("path") != request.operation_id
            or record.get("query_hash") != digest(request.original)):
        return False
    return saved_body(api, record) == PROTECT_ABSENCE_BODY


def saved_body(api, record):
    path = api.client.state.root / "observations" / (record["id"] + ".fernet")
    envelope = json_value(api.client.state.cipher().decrypt(path.read_bytes()))
    require(envelope.get("request_id") == record["id"] and envelope.get("path") == record["path"]
            and envelope.get("query_hash") == record["query_hash"]
            and envelope.get("command_id") == record.get("command_id"), "configuration_batch_evidence_unbound")
    return base64.b64decode(envelope["body"], validate=True)


def observe_protect(api, session, grant, cid, *, missing_allowed=False):
    params = {"path_parameters": {"campaignId": cid}}
    try:
        data, proof = observed_read(api, session, grant, PROTECT, **params)
    except ConnectorError as exc:
        if exc.code != "provider_http_error" or exc.details.get("http_status") != 404:
            raise
        record = session.data["requests"][-1]
        request = api._request(PROTECT, **params)
        if not missing_allowed or not exact_absence(api, session, grant, request, record):
            raise ConnectorError("binom_protect_absence_unproven", campaign_id=cid) from None
        return None, {"request_id": record["id"], "http_status": 404}
    require(isinstance(data, dict) and all(type(data.get(key)) is bool for key in PROTECT_FIELDS),
            "binom_protect_settings_incomplete")
    return data, proof


def wave_before(wave, api, operation, params, *, consume):
    if wave is None:
        return None
    wave.check(api)
    request = api._request(operation, **params)
    key = (operation, digest(request.original))
    return wave.observed.pop(key, None) if consume else wave.observed.get(key)


def verification_reads(api, spec, wave):
    operation, path_param = (DETAIL, "id") if spec["kind"] == "rotation_edit" else (PROTECT, "campaignId")
    extra = 0
    count = len(spec["before"])
    for cid in spec["before"]:
        params = {"path_parameters": {path_param: cid}}
        if wave_before(wave, api, operation, params, consume=False) is None:
            extra += 1
    if spec["kind"] == "rotation_edit" and spec.get("bound"):
        return count + extra + 1 + bool(extra)
    if spec["kind"] == "protect_change" and spec.get("missing_ids") and extra:
        extra += 1 + len(spec["missing_ids"])
    return count + extra


def confirm_existing(api, session, grant, ids):
    license_data, proof = observed_read(api, session, grant, LICENSE)
    require(isinstance(license_data, dict) and license_data.get("isDisabled") is False
            and isinstance(license_data.get("tier"), str) and bool(license_data["tier"]),
            "binom_protect_license_unconfirmed")
    for cid in ids:
        data, _ = observed_read(api, session, grant, "get_v1_campaign_get", path_parameters={"id": cid})
        require(isinstance(data, dict) and str(data.get("id")) == cid
                and data.get("deletedAt") is None, "binom_protect_campaign_unconfirmed")
    return proof


def inspect_configurations(api, session, grant, spec, *, before, wave=None, reconcile=False):
    rotation = spec["kind"] == "rotation_edit"
    missing_ids = spec.get("missing_ids", [])
    if not rotation and missing_ids and (reconcile or before and any(
        wave_before(wave, api, PROTECT, {"path_parameters": {"campaignId": cid}}, consume=False) is None
        for cid in missing_ids
    )):
        confirm_existing(api, session, grant, missing_ids)
    operation, path_param = (DETAIL, "id") if rotation else (PROTECT, "campaignId")
    keys = spec["before"] if before else spec["expected"]
    observations, proofs = {}, {}
    for cid in keys:
        params = {"path_parameters": {path_param: cid}}
        cached = wave_before(wave, api, operation, params, consume=True) if before else None
        if cached is not None:
            value, evidence = cached
        elif rotation:
            value, evidence = observed_read(api, session, grant, DETAIL, **params)
        else:
            value, evidence = observe_protect(api, session, grant, cid, missing_allowed=cid in missing_ids
                                             and (before or reconcile))
        if rotation:
            value = rotation_snapshot(api.catalog, value, cid,
                                      spec.get("before_child_names" if before else "child_names"))
            if value["campaign_ids"] or spec.get("bound"):
                if cached is None:
                    listed, proof = observed_read(
                        api, session, grant, ATTACHED, path_parameters={"rotationId": cid})
                    require(row_ids(listed) == value["campaign_ids"], "rotation_attachments_mismatch")
                    evidence = evidence | {"attachments": proof}
                else:
                    require("attachments" in evidence, "rotation_attachments_unconfirmed")
        observations[cid], proofs[cid] = value, evidence
    return observations, proofs


def matches(spec, observations, *, before=False):
    expected = spec["before" if before else "expected"]
    if not before and spec["kind"] == "rotation_edit" and spec.get("generated_route_ids") is True:
        observed, requested = rotation_comparison(observations, expected)
        return equivalent(observed, requested)
    if before or spec["kind"] == "rotation_edit":
        return equivalent(observations, expected)
    return all(equivalent(observations[cid], row) if spec["before"][cid] is not None else
               isinstance(observations[cid], dict)
               and all(type(row.get(key)) is bool and observations[cid].get(key) is row[key]
                       for key in PROTECT_FIELDS)
               for cid, row in expected.items())


def verify(api, session, grant, op, intent, *, before, wave=None):
    spec = intent["verification"]
    if before:
        try:
            observed, proofs = inspect_configurations(api, session, grant, spec, before=True, wave=wave)
        except ConnectorError as exc:
            if exc.code in {"rotation_attachments_mismatch", "rotation_child_display_name_mismatch"}:
                op["state"] = "conflict"
                session.save()
            raise
    else:
        observed, proofs = inspect_configurations(api, session, grant, spec, before=False)
    valid = matches(spec, observed, before=before)
    op["verification_result"] = {"kind": spec["kind"], "matches": valid,
                                 "phase": "before" if before else "after", "readbacks": proofs,
                                 "observed": observed}
    if not valid:
        op["state"] = "conflict" if before else "verification_failed"
        session.save()
        raise ConnectorError("operation_conflict" if before else "verification_failed")
    return not before


def original_dispatch(api, session, op, intent):
    records = [row for row in session.data["requests"] if row.get("command_id") == op["id"]]
    require(len(records) == 1, "configuration_batch_original_dispatch_unconfirmed")
    record = records[0]
    original_grant = session.data["grants"].get(record.get("grant_id"), {})
    require(record.get("grant_id") == op.get("grant_id") and record.get("path") == op["operation_id"]
            and record.get("method") == api.catalog.policy[op["operation_id"]]["method"]
            and record.get("query_hash") == digest(intent["request"])
            and original_grant.get("binding") == api.client.state.binding
            and original_grant.get("commands", {}).get(op["id"]) == op["fingerprint"],
            "configuration_batch_original_dispatch_unconfirmed")
    return record


def reconcile(api, session, grant, op, intent):
    spec = intent["verification"]
    if op["state"] in {"succeeded", "rejected"}:
        return api._view(op, intent)
    record = original_dispatch(api, session, op, intent)
    if "receipt" not in op:
        api._recover_receipt(session, op, intent)
    observed, proofs = inspect_configurations(api, session, grant, spec, before=False, reconcile=True)
    status = record.get("http_status")
    verified = (status is None or 200 <= status < 300) and matches(spec, observed)
    no_effect = status in {400, 403, 422} and equivalent(observed, spec["before"])
    verdict = "succeeded" if verified else "rejected" if no_effect else "unresolved"
    op.update(state=verdict, verification_result={
        "kind": spec["kind"], "matches": verified, "phase": "reconcile", "readbacks": proofs,
        "observed": observed, "original_request_id": record["id"], "original_http_status": status,
        "confirmed_no_effect": no_effect,
    })
    if verified:
        from .state import now
        op["verified_at"] = now().isoformat()
    session.save()
    return api._view(op, intent)
