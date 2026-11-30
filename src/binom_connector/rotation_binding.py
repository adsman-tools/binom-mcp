"""Exact attachment of an existing Binom rotation using the campaign PATCH."""

from .campaigns import equivalent
from .configuration_batch import ATTACHED, DETAIL, observed_read, original_dispatch, row_ids
from .domains import require
from .errors import ConnectorError
from .security import operation_id
from .state import now

CAMPAIGN = "get_v1_campaign_get"
TAGS = "get_v1_tags_get"
PATCH = "patch_v1_campaign_modify"
READS = (CAMPAIGN, TAGS, DETAIL, ATTACHED)
KIND = "rotation_binding"


def without(row, *keys):
    return {key: value for key, value in row.items() if key not in keys}


def tag_ids(tags):
    require(isinstance(tags, list), "rotation_binding_tags_unconfirmed")
    values = [operation_id(tag["id"] if isinstance(tag, dict) else tag) for tag in tags]
    require(len(set(values)) == len(values), "rotation_binding_tags_unconfirmed")
    return sorted(values)


def read_campaign(read, cid):
    value, ref = read(CAMPAIGN, path_parameters={"id": cid})
    require(
        isinstance(value, dict) and str(value.get("id")) == cid and value.get("deletedAt") is None
        and "rotationId" in value,
        "rotation_binding_campaign_unconfirmed",
    )
    receipts = {"campaign": ref}
    tags = value.get("tags")
    if tags is None:
        tags, receipts["tags"] = read(TAGS, path_parameters={"subject": "campaign", "id": cid})
    return value, tag_ids(tags), receipts


def read_rotation(read, rid):
    value, ref = read(DETAIL, path_parameters={"id": rid})
    attached, attached_ref = read(ATTACHED, path_parameters={"rotationId": rid})
    require(
        isinstance(value, dict) and str(value.get("id")) == rid and isinstance(value.get("rules"), list)
        and isinstance(value.get("defaultPaths"), list) and isinstance(value.get("campaigns"), list),
        "rotation_binding_rotation_unconfirmed",
    )
    ids = row_ids(attached)
    require(row_ids(value["campaigns"]) == ids, "rotation_binding_attachment_views_conflict")
    return without(value, "campaigns"), ids, {"rotation": ref, "attachments": attached_ref}


def projection_matches(before, actual, rotation):
    projected = actual.get("customRotation")
    return (
        projected is None or equivalent(projected, before.get("customRotation"))
        or (isinstance(projected, dict) and projected.get("id") == rotation["id"]
            and equivalent(projected.get("defaultPaths"), rotation["defaultPaths"])
            and equivalent(projected.get("rules"), rotation["rules"]))
    )


def check_request(intent, plan):
    request = intent["request"]
    require(
        intent["operation_id"] == PATCH and request["path_parameters"] == {"id": plan["campaign_id"]}
        and request["body"] == {"rotationId": int(plan["rotation_id"])}
        and not request["query"] and not request["files"],
        "rotation_binding_request_scope_changed",
    )


def inspect(api, session, grant, intent, *, before, wave=None):
    plan = intent["verification"]
    check_request(intent, plan)
    cid, rid = plan["campaign_id"], plan["rotation_id"]

    def read(operation, **params):
        cached = wave.take_before(api, operation, params) if before and wave else None
        return cached if cached is not None else observed_read(api, session, grant, operation, **params)

    campaign, tags, campaign_refs = read_campaign(read, cid)
    rotation, ids, rotation_refs = read_rotation(read, rid)
    initial = plan["campaign_before"]
    before_ids = plan["attachments_before"]
    if before:
        expected_ids = before_ids
        key_matches = campaign.get("rotationId") == initial.get("rotationId") and equivalent(
            campaign.get("customRotation"), initial.get("customRotation"),
        )
    else:
        expected_ids = sorted(set(before_ids) | {int(cid)})
        key_matches = (
            type(campaign.get("rotationId")) is int and campaign["rotationId"] == int(rid)
            and projection_matches(initial, campaign, rotation)
        )
    valid = (
        key_matches and ids == expected_ids and tags == plan["tag_ids"]
        and equivalent(rotation, plan["rotation_before"])
        and equivalent(
            without(initial, "rotationId", "customRotation", "tags"),
            without(campaign, "rotationId", "customRotation", "tags"),
        )
        and (campaign.get("tags") is None or initial.get("tags") is None
             or equivalent(campaign["tags"], initial["tags"]))
    )
    return {
        "kind": KIND, "phase": "before" if before else "after", "matches": valid,
        "campaign_id": cid, "rotation_id": rid, "campaign_rotation_id": campaign["rotationId"],
        "attachments_before": before_ids, "attachments": ids,
        "tag_ids": tags, "readbacks": campaign_refs | rotation_refs,
    }


def verify(api, session, grant, command, intent, *, before, wave):
    result = inspect(api, session, grant, intent, before=before, wave=wave)
    command["verification_result"] = result
    if not result["matches"]:
        command["state"] = "conflict" if before else "verification_failed"
        session.save()
        raise ConnectorError("operation_conflict" if before else "verification_failed")
    return not before


def reconcile(api, session, grant, command, intent):
    if command["state"] in {"succeeded", "rejected"}:
        return api._view(command, intent)
    record = original_dispatch(api, session, command, intent)
    if "receipt" not in command:
        api._recover_receipt(session, command, intent)
    status = record.get("http_status")
    negative = status in {400, 403, 422}
    result = inspect(api, session, grant, intent, before=negative)
    verified = not negative and (status is None or 200 <= status < 300) and result["matches"]
    rejected = negative and result["matches"]
    command.update(
        state="succeeded" if verified else "rejected" if rejected else "unresolved",
        verification_result=result | {
            "phase": "reconcile", "matches": verified, "confirmed_no_effect": rejected,
            "original_request_id": record["id"], "original_http_status": status,
        },
    )
    if verified:
        command["verified_at"] = now().isoformat()
    session.save()
    return api._view(command, intent)
