"""Read and project Binom routes and link parameters without opening any link."""

import re
from datetime import datetime
from urllib.parse import parse_qsl, urlsplit

from .api import ApiService
from .codec import json_bytes
from .errors import ConnectorError
from .security import json_value, operation_id
from .split_model import branch_id, numeric_id, paths, require
from .splits import data, metadata
from .state import now
from .tracking_urls import URL_CUSTOMIZATION, UrlSettings, settings_snapshot

PARAMETER = re.compile(r"[\w.-]{1,80}", re.ASCII)
MACRO = re.compile(r"\{[\w.-]{1,80}\}", re.ASCII)
CARD_READS = {"campaign": "get_v1_campaign_get", "rotation": "get_v1_rotation_get",
              "source": "get_v1_traffic_source_get", "offers": "get_v1_offer_get",
              "networks": "get_v1_affiliate_network_detail"}


def named(value):
    return isinstance(value, str) and PARAMETER.fullmatch(value) is not None


def link(value, *, append=False):
    if not isinstance(value, str) or any(c in value for c in "\r\n\t"):
        raise ValueError("invalid link")
    if append:
        query = value.lstrip("?&")
        if "#" in query or "://" in query:
            raise ValueError("invalid append")
        return None, parse_qsl(query, keep_blank_values=True)
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password
            or parsed.port not in {None, 80 if parsed.scheme == "http" else 443} or parsed.fragment):
        raise ValueError("invalid link")
    return parsed, parse_qsl(parsed.query, keep_blank_values=True)


def query_summary(pairs):
    names, values = [], {}
    for key, value in pairs:
        if not named(key):
            continue
        names.append(key)
        values.setdefault(key, []).append(value)
    return {"parameter_names": names, "duplicates": sorted(key for key, entries in values.items() if len(entries) != 1),
            "empty_parameters": sorted(key for key, entries in values.items() if "" in entries),
            "own_clickid_parameters": sorted(key for key, entries in values.items() if entries == ["{clickid}"])}


def routes(snapshot):
    campaign = snapshot.get("campaign")
    if not isinstance(campaign, dict):
        return [], ["campaign_unavailable"]
    if campaign.get("deletedAt") is not None:
        return [], ["campaign_deleted"]
    rotation_id = campaign.get("rotationId")
    rotation = snapshot.get("rotation") if rotation_id else campaign.get("customRotation")
    if not isinstance(rotation, dict):
        return [], ["rotation_unavailable"]
    attached = rotation.get("campaigns")
    if rotation_id and (str(rotation.get("id", "")) != str(rotation_id) or not isinstance(attached, list) or not any(
        isinstance(row, dict) and str(row.get("id")) == str(campaign["id"]) for row in attached
    )):
        return [], ["rotation_binding_unverified"]
    try:
        rotation_paths = paths(rotation)
        rule_flags = {str(row["id"]): row.get("enabled") for row in rotation["rules"]}
        if len(rule_flags) != len(rotation["rules"]):
            return [], ["rotation_shape_unverified"]
    except (ConnectorError, AttributeError, TypeError):
        return [], ["rotation_shape_unverified"]
    branches, gaps = [], []
    for rule_id, path in rotation_paths:
        flag = rule_flags.get(rule_id, True)
        if flag is False or path.get("enabled") is False or path.get("weight") == 0:
            continue
        anchor = {"campaign_id": str(campaign["id"]), "rotation_id": str(rotation_id) if rotation_id else None,
                  "rule_id": rule_id, "path_id": str(path["id"]) if path["id"] > 0 else None}
        if flag is not True or path.get("enabled") is not True or type(path.get("weight")) is not int or path["weight"] < 0:
            branches.append(anchor | {"destination": "unavailable", "reason": "path_scope_unverified"})
            continue
        landing_rows = path.get("landings")
        landings = []
        if isinstance(landing_rows, list):
            for landing in landing_rows:
                if isinstance(landing, dict) and (landing.get("enabled") is False or landing.get("weight") == 0):
                    continue
                if (isinstance(landing, dict) and landing.get("enabled") is True and type(landing.get("weight")) is int
                        and landing["weight"] > 0 and type(landing.get("id")) is int and landing["id"] >= 0):
                    landings.append({"kind": "direct" if landing.get("id") == 0 else "lander",
                                     "id": str(landing["id"])})
                elif "landing_shape_unverified" not in gaps:
                    gaps.append("landing_shape_unverified")
        if not landings:
            landings = [{"kind": "unavailable", "id": None}]
        count = 0
        for row in path["offers"]:
            if not isinstance(row, dict):
                count += 1
                branches.append(anchor | {"destination": "unavailable", "reason": "offer_branch_shape_unverified"})
                continue
            if row.get("enabled") is False or row.get("weight") == 0:
                continue
            count += 1
            enabled = row.get("enabled") is True and type(row.get("weight")) is int and row["weight"] > 0
            target_id = branch_id(row)
            other = row.get("campaignId")
            destination = "offer" if target_id else "campaign" if type(other) is int and other > 0 else (
                "url" if row.get("directUrl") else "unavailable"
            )
            if not enabled or sum((bool(target_id), bool(other), bool(row.get("directUrl")))) != 1:
                destination = "unavailable"
            for landing in landings:
                branches.append(anchor | {"landing": landing, "destination": destination,
                    "binom_offer_id": target_id if destination == "offer" else None,
                    "target_campaign_id": str(other) if destination == "campaign" else None})
        if not count:
            branches.append(anchor | {"destination": "empty", "reason": "empty_path"})
    if not branches:
        gaps.append("empty_route")
    return branches, gaps


def offer_card(snapshot, key):
    raw = snapshot.get("offers", {}).get(key)
    if not isinstance(raw, dict) or str(raw.get("id")) != key:
        return {"status": "unknown", "reason": "offer_card_unavailable"}
    network = raw.get("affiliateNetworkId")
    base = {"binom_offer_id": key, "binom_affiliate_network_id": network if type(network) is int else None}
    if raw.get("type") != "external":
        return base | {"status": "unknown", "reason": "external_offer_not_confirmed"}
    before = snapshot.get("campaign", {})
    card = snapshot.get("networks", {}).get(str(network), {})
    settings = before.get("campaignSettings") or {}
    if not isinstance(settings, dict):
        return base | {"status": "unknown", "reason": "link_configuration_unavailable"}
    appends = [item["appendToOfferUrl"] for item in (before, settings) if "appendToOfferUrl" in item]
    proof = snapshot.get("receipts", {})
    if (not isinstance(card, dict) or card.get("id") != network or "offerUrlTemplate" not in card or not appends
            or any(value != appends[0] for value in appends) or not evidence(proof, "offer:" + key)
            or not evidence(proof, "network:" + str(network))):
        return base | {"status": "unknown", "reason": "link_configuration_unavailable"}
    try:
        _, query = link(raw.get("url"))
        _, appended = link("" if appends[0] is None else appends[0], append=True)
    except ValueError:
        return base | {"status": "unknown", "reason": "offer_link_or_append_unverified"}
    merged = query_summary(query + appended)
    tail = query[-1][0] if query and named(query[-1][0]) else None
    projection = base | merged | {"card_last_parameter": tail,
                                  "card_own_clickid_parameters": query_summary(query)["own_clickid_parameters"]}
    if card["offerUrlTemplate"] not in (None, ""):
        return projection | {"status": "unknown", "reason": "network_template_effect_unverified"}
    return projection | {"status": "observed"}


def tokens(snapshot):
    source = snapshot.get("source")
    expected = (snapshot.get("campaign") or {}).get("trafficSourceId")
    if (not isinstance(source, dict) or source.get("id") != expected or not isinstance(source.get("tokens"), list)
            or not evidence(snapshot.get("receipts", {}), "source")):
        return None
    return [{"id": row["id"], "parameter": row["parameter"],
             "macro": row["placeholder"] if isinstance(row.get("placeholder"), str) and MACRO.fullmatch(row["placeholder"]) else None,
             "external": row["id"].casefold().replace("_", "") == "externalid"
             or str(row.get("name", "")).casefold().replace(" ", "") == "externalid",
             "hidden": row.get("hideInLink") is True}
            for row in source["tokens"] if isinstance(row, dict) and named(row.get("id")) and named(row.get("parameter"))]


def receipt_view(value):
    if not isinstance(value, dict):
        return {}
    view = {key: value[key] for key in ("request_id", "fetched_at", "source_ref", "state") if isinstance(value.get(key), str)}
    reference = value.get("result_ref")
    if isinstance(reference, dict) and isinstance(reference.get("ref"), str):
        view["result_ref"] = reference["ref"]
    return view


def evidence(receipts, key):
    proof = receipt_view(receipts.get(key))
    return bool(proof.get("source_ref") or proof.get("request_id")) and proof.get("state") != "unavailable"


def project(spec, snapshot):
    tracker, cid = operation_id(spec["tracker_id"]), numeric_id(spec["campaign_id"])
    require(isinstance(snapshot, dict) and all(isinstance(snapshot.get(key, {}), dict)
            for key in ("offers", "networks", "receipts")), "click_chain_snapshot_invalid")
    require(snapshot.get("tracker_id") == tracker and str(snapshot.get("campaign_id")) == cid,
            "click_chain_snapshot_scope_mismatch")
    campaign = snapshot.get("campaign")
    if campaign is not None:
        require(isinstance(campaign, dict) and str(campaign.get("id")) == cid, "click_chain_campaign_scope_mismatch")
    try:
        valid_time = datetime.fromisoformat(snapshot.get("observed_at"))
    except (TypeError, ValueError):
        raise ConnectorError("click_chain_observation_time_required") from None
    require(valid_time.utcoffset() is not None, "click_chain_observation_time_required")
    branches, gaps = routes(snapshot)
    if snapshot.get("projection") == "default_only":
        gaps.append("historical_rules_not_in_projection")
    receipts = snapshot.get("receipts", {})
    if campaign is not None and not evidence(receipts, "campaign"):
        gaps.append("campaign_receipt_unavailable")
    if campaign and campaign.get("rotationId") and not evidence(receipts, "rotation"):
        gaps.append("rotation_receipt_unavailable")
    offers = {key: offer_card(snapshot, key) for key in dict.fromkeys(
        row["binom_offer_id"] for row in branches if row["destination"] == "offer"
    )}
    customization = UrlSettings(snapshot.get("url_customization"), tracker)
    result = {"tracker_id": tracker, "campaign_id": cid, "observed_at": valid_time.isoformat(),
            "state": "partial" if gaps or not branches or any(row["destination"] != "offer" for row in branches)
            or any(row["status"] != "observed" for row in offers.values()) else "observed",
            "routes": branches, "offers": offers, "source_tokens": tokens(snapshot), "gaps": gaps,
            "evidence": {name: receipt_view(value) for name, value in receipts.items()},
            "provider_requests": 0, "external_writes": 0}
    if customization.evidence is not None:
        result["url_customization"] = customization.evidence
    return result


def capture(client, spec):
    tracker, cid, grant = operation_id(spec["tracker_id"]), numeric_id(spec["campaign_id"]), operation_id(spec["grant_id"])
    require(client.profile.tracker_id == tracker, "click_chain_tracker_scope_mismatch")
    api = ApiService(client)
    receipts, attempts = {}, 0

    def fetch(key, operation, **parameters):
        nonlocal attempts
        attempts += 1
        try:
            receipt = api.read(grant, operation, **parameters)
        except ConnectorError:
            receipts[key] = {"state": "unavailable"}
            return None
        receipts[key] = metadata(receipt)
        return data(api, receipt)

    identity = fetch("identity", "get_v1_license_tracker_id")
    require(identity == tracker, "click_chain_tracker_identity_unverified")
    snap = {"tracker_id": tracker, "campaign_id": cid, "campaign": fetch("campaign", CARD_READS["campaign"],
            path_parameters={"id": cid}), "offers": {}, "networks": {}, "receipts": receipts}
    settings = fetch("url_customization", URL_CUSTOMIZATION)
    snap["url_customization"] = settings_snapshot(tracker, settings, receipts["url_customization"])
    campaign = snap["campaign"] or {}
    if campaign:
        require(str(campaign.get("id")) == cid, "click_chain_campaign_scope_mismatch")
    for key, field in (("rotation", "rotationId"), ("source", "trafficSourceId")):
        if campaign.get(field):
            identifier = numeric_id(campaign[field])
            card = fetch(key, CARD_READS[key], path_parameters={"id": identifier})
            if isinstance(card, dict) and str(card.get("id", identifier)) == identifier:
                snap[key] = card | {"id": int(identifier)}
    branches, _ = routes(snap)
    for offer_id in dict.fromkeys(row["binom_offer_id"] for row in branches if row["destination"] == "offer"):
        payload = fetch("offer:" + offer_id, CARD_READS["offers"], path_parameters={"id": offer_id}) or {}
        if isinstance(payload.get("offer"), dict) and str(payload["offer"].get("id", offer_id)) == offer_id:
            snap["offers"][offer_id] = payload["offer"] | {"id": int(offer_id)}
    for network in dict.fromkeys(card.get("affiliateNetworkId") for card in snap["offers"].values()):
        if network:
            key = numeric_id(network)
            payload = fetch("network:" + key, CARD_READS["networks"], path_parameters={"id": key}) or {}
            card = payload.get("affiliateNetwork", payload)
            if isinstance(card, dict) and str(card.get("id", key)) == key:
                snap["networks"][key] = card | {"id": int(key)}
    snap["observed_at"] = now().isoformat()
    return snap, attempts


def inspect(client, spec):
    require(isinstance(spec, dict) and set(spec) <= {"tracker_id", "campaign_id", "snapshot", "snapshot_ref", "grant_id"}
            and len({"snapshot", "snapshot_ref", "grant_id"} & spec.keys()) == 1, "click_chain_input_invalid")
    if "snapshot" in spec:
        return project(spec, spec["snapshot"])
    api = ApiService(client)
    if "snapshot_ref" in spec:
        snap = json_value(api.objects.get(spec["snapshot_ref"], kind="result")["body"])
        return project(spec, snap) | {"snapshot_ref": spec["snapshot_ref"]}
    snap, attempts = capture(client, spec)
    result = project(spec, snap)
    ref = api.objects.put(json_bytes(snap), kind="result", content_type="application/json")
    return result | {"snapshot_ref": ref["ref"], "provider_requests": None, "read_attempts": attempts}


class ClickChainService:
    def __init__(self, client):
        self.client = client

    def inspect(self, spec):
        return inspect(self.client, spec)
