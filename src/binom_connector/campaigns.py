"""Campaign convenience plans. Configuration changes never imply historical cost recalculation."""

from copy import deepcopy
from datetime import datetime, timedelta
from decimal import Decimal

from .api import ApiService, guard_unresolved
from .errors import ConnectorError
from .reports import page
from .reports import query as report_query
from .security import identifier, json_value, operation_id
from .state import digest

FLAT = {"costModel": ("cost", "model"), "amount": ("cost", "money", "amount"),
        "currency": ("cost", "money", "currency"), "isAuto": ("cost", "isAuto"),
        "hideReferrerType": ("hideReferrer", "type"), "hideReferrerDomain": ("hideReferrer", "domain")}
FULL_REQUIRED = {"name", "trafficSourceId", "costModel", "amount", "currency", "isAuto",
                 "hideReferrerType", "hideReferrerDomain", "domainUuid", "distributionType",
                 "rotationId", "customRotation", "campaignSettings"}
MAX_CAMPAIGNS = 100


def project(catalog, value, schema):
    schema = catalog.resolve(schema)
    if schema.get("oneOf"):
        schema = catalog.resolve(schema["oneOf"][0])
    if isinstance(value, dict) and "properties" in schema:
        return {k: project(catalog, value[k], s) for k, s in schema["properties"].items() if k in value}
    if isinstance(value, list):
        return [project(catalog, v, schema.get("items", {})) for v in value]
    return deepcopy(value)


def full_body(catalog, snapshot):
    schema = catalog.describe("put_v1_campaign_edit")["request_body"]["content"]["application/json"]["schema"]
    body = {k: deepcopy(snapshot[k]) for k in schema["properties"] if k in snapshot}
    try:
        for k, path in FLAT.items():
            value = snapshot
            for part in path:
                value = value[part]
            body[k] = value
    except (KeyError, TypeError):
        raise ConnectorError("campaign_round_trip_unavailable") from None
    return project(catalog, body, schema)


def creation_payload(catalog, snapshot, *, name, domain_uuid):
    """Project the full template into Create, with provider-generated keys and own paths."""
    schema = catalog.describe("post_v1_campaign_create")["request_body"]["content"]["application/json"]["schema"]
    body = project(catalog, full_body(catalog, snapshot), schema)
    body.update(name=name, domainUuid=operation_id(domain_uuid))
    body.pop("key", None)
    rotation = body.get("customRotation")
    if body.get("rotationId") is None and isinstance(rotation, dict):
        paths = list(rotation.get("defaultPaths", []))
        for rule in rotation.get("rules", []):
            rule.pop("id", None)
            paths.extend(rule.get("paths", []))
        for path in paths:
            path.pop("id", None)
    return body


def updated(snapshot, changes):
    result = deepcopy(snapshot)
    for key, value in changes.items():
        if key in FLAT:
            target = result
            path = FLAT[key]
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = deepcopy(value)
        elif key == "campaignSettings" and isinstance(value, dict):
            result[key] = result.get(key, {}) | deepcopy(value)
        else:
            result[key] = None if key == "groupUuid" and value in ("none", "erase", "empty") else deepcopy(value)
    return result


def equivalent(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(equivalent(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(equivalent(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, (Decimal, int)) and isinstance(b, (Decimal, int)):
        return a == b
    return type(a) is type(b) and a == b


def rotation_comparison(actual, expected):
    """Ignore generated internal IDs only where no ID was requested, retain supplied reference/path IDs."""
    actual, expected = deepcopy(actual), deepcopy(expected)
    if isinstance(actual, dict) and isinstance(expected, dict):
        if "id" not in expected or expected.get("id") is None:
            actual.pop("id", None)
            expected.pop("id", None)
        for key in actual.keys() & expected.keys():
            actual[key], expected[key] = rotation_comparison(actual[key], expected[key])
    elif isinstance(actual, list) and isinstance(expected, list):
        for n in range(min(len(actual), len(expected))):
            actual[n], expected[n] = rotation_comparison(actual[n], expected[n])
    return actual, expected


def fetch(api, session, grant, campaign_id, *, readbacks=None):
    request = api._request("get_v1_campaign_get", path_parameters={"id": campaign_id})
    receipt, _ = api.client.declared(session, grant, request)
    value = json_value(receipt["body"])
    if not isinstance(value, dict) or str(value.get("id")) != campaign_id:
        raise ConnectorError("campaign_identity_mismatch")
    if readbacks is not None:
        readbacks[campaign_id] = {
            "request_id": receipt["request_id"],
            "result_ref": api.objects.put(receipt["body"], kind="result", content_type=receipt["content_type"]),
        }
    return value


def comparable_configuration(value, *, rename):
    if not rename or not isinstance(value.get("tags"), list):
        return value
    # This count changes when any campaign is assigned to a tag.
    return value | {"tags": [
        {key: item for key, item in tag.items() if key != "campaignCount"}
        if isinstance(tag, dict) else tag for tag in value["tags"]
    ]}


def verify_campaign(api, session, grant_id, op, intent, *, before=False):
    spec = intent["verification"]
    rename = op["operation_id"] == "put_v1_campaign_rename"
    if before:
        for key, snapshot in spec.get("before", {}).items():
            actual = fetch(api, session, grant_id, key)
            if not equivalent(comparable_configuration(actual, rename=rename),
                              comparable_configuration(snapshot, rename=rename)):
                op["state"] = "conflict"
                session.save()
                raise ConnectorError("operation_conflict")
        return False
    if spec["kind"] == "campaign_create":
        receipt = op.get("receipt", {})
        response = json_value(api.objects.get(receipt["result_ref"]["ref"])["body"]) if receipt else {}
        created = response.get("id") if isinstance(response, dict) else None
        if created is None:
            # A matching campaign name is NOT proof that a lost POST created it.
            return False
        readbacks = {}
        actual = fetch(api, session, grant_id, identifier(str(created)), readbacks=readbacks)
        schema = api.catalog.describe("post_v1_campaign_create")["request_body"]["content"]["application/json"]["schema"]
        current = project(api.catalog, full_body(api.catalog, actual), schema)
        expected = spec["requested"]
        checked = {k: current.get(k) for k in expected}
        if "customRotation" in expected:
            checked["customRotation"], expected_rotation = rotation_comparison(
                checked["customRotation"], expected["customRotation"])
            expected = expected | {"customRotation": expected_rotation}
        matched = equivalent(checked, expected)
        op["verification_result"] = {"kind": "created_id_readback", "created_id": str(created),
                                      "requested_fields_match": matched, "readbacks": readbacks}
    else:
        matched = True
        readbacks = {}
        for key, expected in spec["expected"].items():
            actual = fetch(api, session, grant_id, key, readbacks=readbacks)
            for ignored in spec.get("derived_fields", []):
                actual.pop(ignored, None)
            compared = deepcopy(expected)
            if op["operation_id"] == "post_v1_campaigns_change_cost" and intent["request"]["body"].get("isAuto") is True:
                # Enabling Auto Cost resets the configured amount to zero.
                compared["cost"]["money"]["amount"] = 0
            for ignored in spec.get("derived_fields", []):
                compared.pop(ignored, None)
            if spec.get("project_rotation"):
                schema = api.catalog.describe("put_v1_campaign_edit")["request_body"]["content"][
                    "application/json"]["schema"]["properties"]["customRotation"]
                actual["customRotation"] = project(api.catalog, actual.get("customRotation"), schema)
                compared["customRotation"] = project(api.catalog, compared.get("customRotation"), schema)
                actual["customRotation"], compared["customRotation"] = rotation_comparison(
                    actual["customRotation"], compared["customRotation"])
            matched = equivalent(comparable_configuration(actual, rename=rename),
                                 comparable_configuration(compared, rename=rename)) and matched
        op["verification_result"] = {"kind": "full_campaign_readback", "matches": matched,
                                      "derived_fields_excluded": spec.get("derived_fields", []),
                                      "rotation_compared_as_request": bool(spec.get("project_rotation")),
                                      "readbacks": readbacks}
    if not matched:
        op["state"] = "verification_failed"
        session.save()
        raise ConnectorError("verification_failed")
    return True


def reconcile_empty_path_rejection(api, session, grant_id, op, intent):
    """Narrow selected-host400 rejection proof, NEVER a generic HTTP400 retry permission.

    Published transactional create + authenticated error evidence + complete fresh all-status index.
    Any candidate, truncated index, different failure or missing evidence remains unresolved.
    """
    import base64

    from cryptography.fernet import InvalidToken
    if op["operation_id"] != "post_v1_campaign_create":
        return False
    request = intent["request"]["body"]
    if request.get("rotationId") is not None:
        return False
    paths = (request.get("customRotation") or {}).get("defaultPaths", [])
    missing = "path" if not paths else "landing" if any(not p.get("landings") for p in paths) else "offer" if any(
        not p.get("offers") for p in paths) else None
    if not missing:
        return False
    records = [r for r in session.data["requests"] if r.get("command_id") == op["id"]]
    if len(records) != 1 or records[0].get("http_status") != 400:
        return False
    record = records[0]
    try:
        envelope = json_value(api.client.state.cipher().decrypt((api.client.state.root / "observations" /
            (operation_id(record["id"]) + ".fernet")).read_bytes()))
        if (envelope.get("command_id") != op["id"] or envelope.get("path") != op["operation_id"]
                or envelope.get("query_hash") != digest(intent["request"])):
            return False
        error = json_value(base64.b64decode(envelope["body"], validate=True)).get("errors", {})
    except (OSError, KeyError, ValueError, InvalidToken, AttributeError):
        return False
    title = str(error.get("title", "")) + str(error.get("detail", ""))
    message = str(error.get("message", "")).casefold()
    if "InvalidArgumentException" not in title or not all(v in message for v in ("at least one", missing, "must")):
        return False
    start = datetime.fromisoformat(op["created_at"]).replace(tzinfo=None, hour=0, minute=0, second=0, microsecond=0)
    params = dict(report_query(start.isoformat(), (start + timedelta(days=1)).isoformat(), "UTC", limit=1000))
    params["limit"] = 1000
    params["offset"] = 0
    params["status"] = "all"
    query = api._request("get_v1_campaign_stats", query=params)
    receipt, _ = api.client.declared(session, grant_id, query)
    index = page(json_value(receipt["body"]), "stats", limit=1000, offset=0)
    if (index["has_more"] or any(not isinstance(row.get("name"), str) for row in index["rows"])
            or any(row["name"] == request["name"] for row in index["rows"])):
        return False
    op.update(state="rejected", error_code=f"campaign_{missing}_required", verification_result={
        "kind": "precondition_rejection_and_absence", "http_status": 400, "error_observation": record["id"],
        "fresh_all_status_index": receipt["request_id"], "candidate_count": 0, "index_complete": True,
        "resend_performed": False})
    return True


class CampaignService:
    def __init__(self, client):
        self.api = ApiService(client)

    def prepare(self, grant_id, command_id, action, *, campaign_ids=None, changes=None, payload=None,
                configuration_receipts=None, configuration_binding_receipts=None):
        current = ApiService(self.api.client)
        # Local plans do not consume or require a provider read grant.
        self.api = current if action in {"create", "recalculate", "recalculate_batch"} else current.for_contract(grant_id=grant_id)
        changes = {} if changes is None else changes
        if not isinstance(changes, dict) or action not in {"create", "edit", "patch", "rename", "domain", "cost", "recalculate", "recalculate_batch"}:
            raise ConnectorError("invalid_campaign_plan")
        ids = [identifier(key) for key in campaign_ids or []]
        if len(set(ids)) != len(ids) or len(ids) > MAX_CAMPAIGNS or any(not key.isdecimal() for key in ids):
            raise ConnectorError("invalid_campaign_scope")
        verification = None
        if configuration_receipts is not None or configuration_binding_receipts is not None:
            from .cost_execution import configuration_verification
            if action not in {"rename", "recalculate", "recalculate_batch"}:
                raise ConnectorError("cost_configuration_receipts_not_applicable")
            if configuration_binding_receipts is not None and action not in {"recalculate", "recalculate_batch"}:
                raise ConnectorError("cost_configuration_receipts_not_applicable")
            verification = configuration_verification(
                self.api, ids, {} if configuration_receipts is None else configuration_receipts,
                configuration_binding_receipts,
            )
        if action == "create":
            if ids or changes or not isinstance(payload, dict) or not FULL_REQUIRED <= set(payload):
                raise ConnectorError("campaign_full_configuration_required")
            if payload.get("rotationId") is None:
                paths = (payload.get("customRotation") or {}).get("defaultPaths", [])
                if (not paths or any(not path.get("landings") or not path.get("offers") for path in paths)):
                    raise ConnectorError("campaign_rotation_requires_path_landing_offer")
            req = self.api._request("post_v1_campaign_create", body=payload)
            return self.api.prepare(command_id, req.operation_id, body=payload,
                _verification={"kind": "campaign_create", "requested": req.body})
        if not ids or action not in {"domain", "recalculate_batch"} and len(ids) != 1:
            raise ConnectorError("invalid_campaign_scope")
        if action == "recalculate_batch":
            from .costs import batch_body
            if changes:
                raise ConnectorError("invalid_campaign_plan")
            return self.api.prepare(command_id, "put_v1_campaigns_clicks_update_cost_batch",
                                    body=batch_body(ids, payload), _verification=verification)
        if action == "recalculate":
            required = {"dateFrom", "dateTo", "timezone", "model", "currency", "cost"}
            if (not isinstance(payload, dict) or not required <= set(payload) or changes
                    or "tokenFilters" in payload and ("tokenId" in payload or "tokenValue" in payload)):
                raise ConnectorError("explicit_recalculation_scope_required")
            scope = dict(report_query(payload["dateFrom"], payload["dateTo"], payload["timezone"]))
            body = payload | {k: scope[k] for k in ("dateFrom", "dateTo", "datePreset", "timezone")}
            return self.api.prepare(command_id, "put_v1_campaign_clicks_update_cost",
                                    path_parameters={"id": ids[0]}, body=body, _verification=verification)
        if payload is not None or not changes:
            raise ConnectorError("invalid_campaign_plan")
        before = verification["before"] if verification is not None else {}
        with self.api.client.state.session() as session:
            guard_unresolved(session)
            if verification is None:
                for key in ids:
                    before[key] = fetch(self.api, session, grant_id, key)
        derived, project_rotation = [], False
        if action == "domain":
            if set(changes) != {"domainUuid"}:
                raise ConnectorError("invalid_domain_change")
            operation_id(changes["domainUuid"])
            op, path = "post_v1_campaigns_change_domain", {}
            body = {"ids": [int(key) for key in ids], **changes}
            expected = {key: updated(value, changes) for key, value in before.items()}
            derived = ["link", "isDomainBanned"]
        elif action == "cost":
            if not set(changes) <= {"costModel", "amount", "currency", "isAuto"} or any(v is None for v in changes.values()):
                raise ConnectorError("invalid_cost_configuration")
            source = full_body(self.api.catalog, before[ids[0]])
            body = {"ids": [int(ids[0])], **{k: source[k] for k in ("costModel", "amount", "currency", "isAuto")}, **changes}
            op, path = "post_v1_campaigns_change_cost", {}
            validated = self.api._request(op, path_parameters=path, body=body).body
            if validated["isAuto"] is True:
                if "amount" in changes and validated["amount"] != 0:
                    raise ConnectorError("manual_amount_conflicts_with_auto_cost")
                body["amount"] = "0"
            validated = self.api._request(op, path_parameters=path, body=body).body
            expected = {ids[0]: updated(before[ids[0]], {k: v for k, v in validated.items() if k != "ids"})}
        else:
            path = {"id": ids[0]}
            op = "put_v1_campaign_edit" if action == "edit" else "put_v1_campaign_rename" if action == "rename" else "patch_v1_campaign_modify"
            if action == "rename" and set(changes) != {"name"}:
                raise ConnectorError("rename_name_only_required")
            if any(v is None for v in changes.values()):
                raise ConnectorError("campaign_null_change_ambiguous; use explicit full request")
            body = full_body(self.api.catalog, before[ids[0]]) | changes if action == "edit" else changes
            if action == "edit" and "campaignSettings" in changes:
                body["campaignSettings"] = full_body(self.api.catalog, before[ids[0]])["campaignSettings"] | changes["campaignSettings"]
            validated = self.api._request(op, path_parameters=path, body=body).body
            expected = {ids[0]: updated(before[ids[0]], validated)}
            if set(changes) & {"key", "domainUuid", "trafficSourceId", "campaignSettings"}:
                derived.append("link")
            if "domainUuid" in changes:
                derived.append("isDomainBanned")
            if "trafficSourceId" in changes:
                derived.append("tokens")
            project_rotation = action == "edit"
        verification = {"kind": "campaign_change", "before": before, "expected": expected,
                        "derived_fields": derived, "project_rotation": project_rotation}
        if configuration_receipts is not None:
            verification["configuration_receipts"] = configuration_receipts
        return self.api.prepare(command_id, op, path_parameters=path, body=body, _verification=verification)
