"""Exact custom-rotation selection, transformations and configured split shares."""

from copy import deepcopy
from decimal import Decimal

from .errors import ConnectorError


def require(value, code):
    if not value:
        raise ConnectorError(code)


def numeric_id(value):
    require(
        type(value) in (str, int) and str(value).isascii() and str(value).isdigit(),
        "split_numeric_id_required",
    )
    require(int(value) > 0 and str(int(value)) == str(value), "split_numeric_id_required")
    return str(value)


def weight(value):
    require(type(value) is int and value >= 0, "split_nonnegative_integer_weight_required")
    return value


def paths(rotation):
    require(
        isinstance(rotation, dict)
        and isinstance(rotation.get("defaultPaths"), list)
        and isinstance(rotation.get("rules"), list),
        "split_rotation_shape_invalid",
    )
    found = []
    for path in rotation["defaultPaths"]:
        found.append((None, path))
    for rule in rotation["rules"]:
        require(
            type(rule.get("id")) is int and isinstance(rule.get("paths"), list), "split_rule_shape_invalid"
        )
        found.extend((str(rule["id"]), path) for path in rule["paths"])
    require(
        all(type(path.get("id")) is int and isinstance(path.get("offers"), list) for _, path in found),
        "split_path_shape_invalid",
    )
    require(len({(rule_id, path["id"]) for rule_id, path in found}) == len(found), "split_duplicate_path")
    return found


def selected_paths(rotation, campaign_id, scope):
    available = paths(rotation)
    if scope.get("all_paths") is True:
        return available
    wanted = [
        (str(row["rule_id"]) if row.get("rule_id") is not None else None, row["path_id"])
        for row in scope["targets"]
        if row["campaign_id"] == campaign_id
    ]
    require(wanted and len(set(wanted)) == len(wanted), "split_exact_path_selection_required")
    selected = [(rule_id, path) for rule_id, path in available if (rule_id, path["id"]) in wanted]
    require(len(selected) == len(wanted), "split_selected_path_missing")
    return selected


def branch_id(branch):
    offer_id = branch.get("offerId")
    return str(offer_id) if type(offer_id) is int and offer_id > 0 else None


def usable(path):
    return [
        row
        for row in path["offers"]
        if row.get("enabled") is True
        and weight(row.get("weight", 0)) > 0
        and (branch_id(row) or row.get("campaignId") or row.get("directUrl"))
    ]


def transform(rotation, campaign_id, spec):
    result = deepcopy(rotation)
    action, requested = spec["action"], set(spec.get("offer_ids", []))
    hits = set()
    changes = []
    for rule_id, path in selected_paths(result, campaign_id, spec["scope"]):
        prior = deepcopy(path["offers"])
        ids = [branch_id(row) for row in prior if branch_id(row)]
        require(len(ids) == len(set(ids)), "split_offer_duplicated_in_path")
        if action == "equal":
            for row in path["offers"]:
                if row.get("enabled") is True:
                    row["weight"] = 100
        elif action == "add":
            offer_id = spec["offer_ids"][0]
            existing = next((row for row in path["offers"] if branch_id(row) == offer_id), None)
            if existing is None:
                path["offers"].append(
                    {
                        "offerId": int(offer_id),
                        "campaignId": 0,
                        "directUrl": "",
                        "enabled": spec["enabled"],
                        "weight": spec["weight"],
                    }
                )
            else:
                existing.update(enabled=spec["enabled"], weight=spec["weight"])
            hits.add(offer_id)
        else:
            for row in path["offers"]:
                identity = branch_id(row)
                if identity not in requested:
                    continue
                hits.add(identity)
                if action in {"pause", "unpause"}:
                    row["enabled"] = action == "unpause"
                elif action == "weights":
                    row["weight"] = spec["weights"][identity]
            if action == "remove":
                path["offers"] = [row for row in path["offers"] if branch_id(row) not in requested]
        if prior != path["offers"]:
            require(path["offers"], "split_cannot_empty_path")
            active_rule = (
                rule_id is None
                or next(rule for rule in result["rules"] if str(rule["id"]) == rule_id).get("enabled") is True
            )
            if path.get("enabled") is True and active_rule:
                require(usable(path), "split_cannot_leave_unroutable_path")
            changes.append(
                {
                    "campaign_id": campaign_id,
                    "path_id": path["id"],
                    "rule_id": rule_id,
                    "before": prior,
                    "after": deepcopy(path["offers"]),
                }
            )
    require(action == "equal" or requested <= hits, "split_requested_offer_missing")
    return result, changes


def display(rotation):
    output = []
    for rule_id, path in paths(rotation):
        eligible = usable(path)
        total = sum(row["weight"] for row in eligible)
        rows = []
        for branch in path["offers"]:
            share = Decimal(branch["weight"]) * 100 / total if branch in eligible and total else Decimal(0)
            rows.append(
                {
                    "offer_id": branch_id(branch),
                    "name": branch.get("name"),
                    "enabled": branch.get("enabled"),
                    "weight": branch.get("weight"),
                    "share_percent": str(share),
                    "other_campaign_id": branch.get("campaignId") or None,
                    "direct_branch": bool(branch.get("directUrl")),
                }
            )
        output.append(
            {
                "path_id": path["id"],
                "rule_id": rule_id,
                "name": path.get("name"),
                "enabled": path.get("enabled"),
                "offers": rows,
                "share_basis": "configured enabled positive-weight branches",
            }
        )
    return output


def validate(spec, tracker_id, *, view=False):
    require(isinstance(spec, dict), "split_spec_required")
    allowed = {
        "job_id",
        "authorization_ref",
        "tracker_id",
        "campaign_ids",
        "action",
        "offer_ids",
        "weights",
        "weight",
        "enabled",
        "scope",
        "budget",
    }
    require(not set(spec) - allowed, "split_unknown_spec_field")
    value = deepcopy(spec)
    require(
        value.get("tracker_id", tracker_id) == tracker_id and tracker_id, "split_tracker_binding_mismatch"
    )
    value["tracker_id"] = tracker_id
    ids = value.get("campaign_ids")
    require(isinstance(ids, list) and ids and len(ids) <= 100, "split_campaign_scope_required")
    value["campaign_ids"] = [numeric_id(key) for key in ids]
    require(len(set(value["campaign_ids"])) == len(ids), "split_duplicate_campaign")
    require(
        isinstance(value.get("authorization_ref"), str) and 0 < len(value["authorization_ref"]) <= 1000,
        "split_owner_authorization_required",
    )
    scope = value.setdefault("scope", {"all_paths": True} if view else {})
    require(
        isinstance(scope, dict)
        and (
            scope == {"all_paths": True} or set(scope) == {"targets"} and isinstance(scope["targets"], list)
        ),
        "split_explicit_path_scope_required",
    )
    if "targets" in scope:
        for row in scope["targets"]:
            require(
                isinstance(row, dict) and not set(row) - {"campaign_id", "path_id", "rule_id"},
                "split_path_selection_invalid",
            )
            row["campaign_id"] = numeric_id(row.get("campaign_id"))
            require(
                row["campaign_id"] in value["campaign_ids"]
                and type(row.get("path_id")) is int
                and (row.get("rule_id") is None or type(row["rule_id"]) is int),
                "split_path_selection_invalid",
            )
    if view:
        require(value.get("action", "view") == "view", "split_view_action_invalid")
        value["action"] = "view"
        return value
    require(
        value.get("action") in {"pause", "unpause", "weights", "equal", "add", "remove"},
        "split_action_invalid",
    )
    if value["action"] == "weights":
        require("offer_ids" not in value, "split_weight_map_is_the_offer_scope")
        require(isinstance(value.get("weights"), dict) and value["weights"], "split_weights_required")
        value["weights"] = {numeric_id(key): weight(number) for key, number in value["weights"].items()}
        value["offer_ids"] = list(value["weights"])
    else:
        require("weights" not in value, "split_unrelated_weight_map")
    if value["action"] != "equal":
        require(isinstance(value.get("offer_ids"), list) and value["offer_ids"], "split_offer_scope_required")
        value["offer_ids"] = [numeric_id(key) for key in value["offer_ids"]]
        require(len(set(value["offer_ids"])) == len(value["offer_ids"]), "split_duplicate_offer")
    else:
        require("offer_ids" not in value, "split_equal_applies_to_enabled_branches")
    if value["action"] == "add":
        require(
            len(value["offer_ids"]) == 1 and type(value.get("enabled")) is bool, "split_add_scope_invalid"
        )
        weight(value.get("weight"))
    else:
        require(not {"weight", "enabled"} & set(value), "split_unrelated_branch_fields")
    return value
