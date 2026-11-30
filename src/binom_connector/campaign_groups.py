"""Complete campaign inventory and exact, independently verified group moves."""

from .campaigns import equivalent
from .configuration_batch import observed_read, original_dispatch
from .errors import ConnectorError
from .security import operation_id
from .split_model import numeric_id, require

INFO = "get_v1_campaign_info"
GROUPS = "get_v1_groups_by_subject"
MOVE = "post_v1_campaigns_change_group"
KIND = "campaign_group_batch"
PAGE_SIZE = 200


def campaign_info(read, max_pages, *, tag=None):
    expected, rows = None, {}
    query = {"datePreset": "today", "timezone": "UTC", "limit": PAGE_SIZE, "status": "all",
             "sortColumn": "clicks", "sortType": "desc"}
    if tag is not None:
        query["tags[]"] = [tag]
    for _ in range(max_pages):
        page = read(INFO, query=query | {"offset": len(rows)})
        require(isinstance(page, list) and page and all(isinstance(row, dict) for row in page),
                "metadata_campaign_info_invalid")
        total = str(page[-1].get("total_count", ""))
        require(page[-1].get("id") == "totals" and total.isascii() and total.isdigit(),
                "metadata_campaign_total_missing")
        size = int(total)
        require((expected is None or size == expected) and len(page) - 1 <= PAGE_SIZE,
                "metadata_campaign_info_drift")
        expected = size
        for row in page[:-1]:
            cid = str(row.get("id"))
            require(cid.isascii() and cid.isdigit() and cid not in rows, "metadata_campaign_info_ambiguous")
            rows[cid] = row
        require(len(rows) <= size, "metadata_campaign_total_mismatch")
        if len(rows) == size:
            return rows
        require(len(page) > 1, "metadata_campaign_info_incomplete")
    raise ConnectorError("metadata_campaign_info_incomplete")


def group_catalogue(read):
    rows = read(GROUPS, path_parameters={"subject": "campaigns"})
    require(isinstance(rows, list) and all(isinstance(row, dict) and isinstance(row.get("name"), str)
                                          and row["name"].strip() for row in rows),
            "metadata_group_catalog_invalid")
    result = {row["name"]: operation_id(row["uuid"]) for row in rows}
    require(len(result) == len(rows) == len(set(result.values())), "metadata_group_catalog_ambiguous")
    return result


def group_membership(rows, campaign_ids):
    result = {}
    for cid in campaign_ids:
        row = rows.get(cid, {})
        require(str(row.get("id")) == cid and row.get("is_deleted") is False and "group_name" in row
                and isinstance(row.get("name"), str) and isinstance(row.get("tags"), list),
                "metadata_campaign_unverified")
        result[cid] = {"group": row["group_name"], "tags": row["tags"], "name": row["name"]}
    return result


def prepare(api, command_id, ids, before, group, group_uuid, max_pages):
    ids = [numeric_id(cid) for cid in ids]
    require(ids and len(set(ids)) == len(ids) and all(cid in before and before[cid]["group"] != group for cid in ids),
            "campaign_group_move_scope_invalid")
    return api.prepare(command_id, MOVE, body={"ids": list(map(int, ids)), "groupUuid": operation_id(group_uuid)},
        _verification={"kind": KIND, "before": before, "group": group, "max_pages": max_pages,
                       "extra_reads": [GROUPS]})


def verify(api, session, grant, command, intent, *, before, wave=None):
    plan = intent["verification"]
    baseline = plan["before"]
    required = intent["request"]["body"]
    proofs = []

    def read(operation, **parameters):
        data, receipt = observed_read(api, session, grant, operation, **parameters)
        proofs.append(receipt)
        return data

    if before:
        current = None
        if wave is not None:
            wave.check(api)
            pinned = getattr(wave, "group_preflight", None)
            if pinned is not None:
                names, current, last_proofs = pinned
                proofs.extend(last_proofs)
        if current is None:
            names = group_catalogue(read)
            current = group_membership(campaign_info(read, plan["max_pages"]), baseline)
        require(names.get(plan["group"]) == required["groupUuid"] and equivalent(current, baseline),
                "campaign_group_precondition_changed")
        command["verification_result"] = {"preflight": proofs}
        return False
    record = original_dispatch(api, session, command, intent)
    require(record["grant_id"] == grant, "campaign_group_original_grant_required")
    after = group_membership(campaign_info(read, plan["max_pages"]), baseline)
    receipt = command.get("receipt", {})
    response = receipt.get("data", {}) if receipt else {}
    ids = set(map(str, required["ids"]))
    expected = {cid: row | {"group": plan["group"]} if cid in ids else row for cid, row in baseline.items()}
    acknowledged = not receipt or (isinstance(response, dict) and response.get("failedIds") == []
        and ("successIds" not in response or (
            isinstance(response["successIds"], list) and len(response["successIds"]) == len(ids)
            and set(map(str, response["successIds"])) == ids)))
    valid = (acknowledged and (record.get("http_status") is None or 200 <= record["http_status"] < 300)
             and equivalent(after, expected))
    command["verification_result"] = {"matches": valid, "groups": {cid: after[cid]["group"] for cid in ids},
                                      "observed": after, "readbacks": proofs, "original_request_id": record["id"],
                                      "ack_observed": bool(receipt)}
    if not valid:
        command["state"] = "unresolved"
    return valid
