"""Offline review of a Binom V2 integrated landing page and its saved source mapping."""

import re
import stat
from collections import Counter
from hashlib import sha256
from io import BytesIO
from lzma import LZMAError
from pathlib import Path
from urllib.parse import parse_qsl, urljoin
from zipfile import BadZipFile, LargeZipFile, ZipFile
from zlib import error as ZlibError

from .errors import ConnectorError
from .lander_markup import DYNAMIC, Markup
from .private_objects import MAX_LANDER_BYTES, PrivateObjects
from .security import operation_id
from .split_model import numeric_id, require
from .state import digest
from .tracking_urls import UrlSettings, Verdict, http_route, observed, other_parameters

ENTRIES = {"index.html", "index.php"}
NAME = re.compile(r"[a-zA-Z_][a-zA-Z0-9_-]{0,79}")
SLOT = re.compile(r"t(?:[1-9]|[12]\d|30)|externalid")
SLOT_ID = re.compile(r"[1-9]|[12][0-9]|30")
POSITIVE = re.compile(r"[1-9][0-9]*", re.ASCII)
V2 = re.compile(r"v?2(?:\.[0-9]+)*")
OFFER_LINK = re.compile(r"^\{(offer_link|offer_link_skip_funnel)\}")
ROUTING_PARAMETERS = frozenset({"lv", "exit", "to_lander", "to_offer", "to_path"})
SYSTEM = frozenset("""
affiliate_network_id affiliate_network_name browser_name browser_version campaign_group_id campaign_group_name
campaign_id campaign campaign_key campaign_name city clickcost clickid continent continent_code country country_code
date device_brand device_model device_name device_type campaign_domain domain cnv_status status cnv_status2 status2
cnv_currecny ip isp landing_id lander landing_name landing_number language lp_key offer_id offer_link offer_name
offer_number os_name os_version path_name path_number payout postback_payout redirect_time referer ref_domain real_domain
region region_code revenue rule_name resolution state state_code traffic_source_id trafficsource traffic_source_name
trafficsource_name uclick unixtime time unixconversiontime user_agent week owner_id user_id owner_name user_name is_bot
landing_level landing_level_next offer_link_skip_funnel
""".split()) | {f"event{i}" for i in range(1, 31)}


def bounded_file(path, limit):
    try:
        with path.open("rb") as stream:
            return stream.read(limit + 1)
    except OSError:
        raise ConnectorError("lander_local_file_unavailable") from None


def root_page(filename, body):
    if filename in ENTRIES:
        return filename, body
    require(Path(filename).suffix.lower() == ".zip", "lander_file_type_unsupported")
    try:
        with ZipFile(BytesIO(body)) as archive:
            seen, entries = set(), []
            for row in archive.infolist():
                name = row.orig_filename
                while name.startswith("./"):
                    name = name[2:]
                relative = name.removesuffix("/")
                kind = stat.S_IFMT(row.external_attr >> 16) if row.create_system == 3 else 0
                require(relative and all(part not in {"", ".", ".."} for part in relative.split("/"))
                        and not any(c in relative for c in "\\:\x00") and not any(ord(c) < 32 for c in relative)
                        and kind in (0, stat.S_IFDIR if row.is_dir() else stat.S_IFREG) and not row.flag_bits & 1,
                        "lander_zip_entry_unsupported")
                key = relative.casefold()
                require(key not in seen, "lander_zip_name_ambiguous")
                seen.add(key)
                if not row.is_dir() and relative.rsplit("/", 1)[-1] in ENTRIES:
                    entries.append((relative, row))
            require(len(entries) == 1 and entries[0][0] in ENTRIES, "lander_zip_requires_one_root_index")
            name, row = entries[0]
            require(row.file_size <= MAX_LANDER_BYTES, "lander_index_size_limit")
            with archive.open(row) as stream:
                content = stream.read(MAX_LANDER_BYTES + 1)
            require(len(content) == row.file_size, "lander_zip_index_size_mismatch")
            return name, content
    except (BadZipFile, LargeZipFile, EOFError, NotImplementedError, RuntimeError, OSError, ValueError, ZlibError, LZMAError):
        raise ConnectorError("lander_zip_unreadable") from None


def decode_page(body):
    try:
        encoding = "utf-8-sig"
        if body.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            encoding = "utf-32"
        elif body.startswith((b"\xff\xfe", b"\xfe\xff")):
            encoding = "utf-16"
        else:
            metadata = re.sub(rb"<!--.*?-->", b"", body[:4096], flags=re.DOTALL)
            declared = re.search(rb"<meta\b[^>]*?\bcharset\s*=\s*[\"']?\s*([a-z0-9_-]+)", metadata, re.I)
            if declared and not body.startswith(b"\xef\xbb\xbf"):
                encoding = declared[1].decode("ascii")
        text = body.decode(encoding)
    except (UnicodeError, LookupError):
        raise ConnectorError("lander_page_encoding_unverified") from None
    require("\0" not in text and DYNAMIC not in text, "lander_page_is_not_supported_text")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def source_mapping(spec, tracker_id, source_id):
    saved = spec.get("source_snapshot")
    if not isinstance(saved, dict):
        return None, {}, "source_snapshot_missing"
    data = {key: saved[key] for key in ("source_id", "source_ref", "observed_at", "request_id")
            if type(saved.get(key)) in {str, int}}
    evidence = data | {"sha256": digest(saved), "complete": saved.get("complete") is True}
    if (saved.get("tracker_id") != tracker_id or str(saved.get("source_id")) != source_id
            or not observed(saved.get("observed_at")) or not isinstance(saved.get("source_ref"), str)
            or not saved["source_ref"] or not isinstance(saved.get("tokens"), list)):
        return evidence, {}, "source_snapshot_scope_unverified"
    indexed = {}
    for row in saved["tokens"]:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            return evidence, {}, "source_snapshot_shape_unverified"
        key = row["id"].lower().replace("_", "")
        if SLOT_ID.fullmatch(key):
            key = "t" + key
        if key in indexed:
            return evidence, {}, "source_snapshot_ambiguous_mapping"
        indexed[key] = row
    return evidence, indexed, None


def context(spec):
    keys = {"mode", "tracker_id", "source_id", "binom_version", "source_snapshot", "click_url", "url_customization",
            "targets", "token_expectations", "file_ref"}
    require(isinstance(spec, dict) and set(spec) <= keys and spec.get("mode", "integrated") in ("integrated", "direct"),
            "lander_check_spec_invalid")
    if spec.get("mode") == "direct":
        return {}
    require("tracker_id" in spec and "source_id" in spec, "lander_tracker_and_source_required")
    tracker_id, source_id = operation_id(spec["tracker_id"]), numeric_id(spec["source_id"])
    selectors, expectations = spec.get("targets", []), spec.get("token_expectations", {})
    require(isinstance(selectors, list) and all(
        isinstance(item, dict) and set(item) in ({"id"}, {"line"}, {"id", "line"})
        and ("id" not in item or isinstance(item["id"], str) and 0 < len(item["id"]) <= 128)
        and ("line" not in item or type(item["line"]) is int and item["line"] > 0)
        for item in selectors
    ), "lander_target_selector_invalid")
    require(isinstance(expectations, dict) and all(
        SLOT.fullmatch(key) and isinstance(expected, dict) and set(expected) in ({"parameter"}, {"macro"}, {"parameter", "macro"})
        and all(isinstance(value, str) and 0 < len(value) <= 128 for value in expected.values())
        for key, expected in expectations.items()
    ), "lander_token_expectations_invalid")
    saved, mapping, reason = source_mapping(spec, tracker_id, source_id)
    version = spec.get("binom_version")
    known_v2 = isinstance(version, str) and V2.fullmatch(version) is not None
    return {"tracker_id": tracker_id, "source_id": source_id, "version": version if isinstance(version, str) else None,
            "v2": known_v2, "source": saved, "mapping": mapping, "source_gap": reason, "targets": selectors,
            "expectations": expectations, "click": http_route(spec.get("click_url")),
            "urls": UrlSettings(spec.get("url_customization") if known_v2 else None, tracker_id)}


def absolute_address(value, bases, target):
    if http_route(value):
        return value
    if not target or len(bases) > 1:
        return None
    scheme, host, port, _, _ = target
    authority = (f"[{host}]" if ":" in host else host) + f":{port}"
    page = f"{scheme}://{authority}/"
    if bases:
        if not isinstance(bases[0], str) or DYNAMIC in bases[0] or "{" in bases[0]:
            return None
        page = urljoin(page, bases[0])
    elif not value.startswith("/"):
        # A path relative to an unknown campaign document path is ambiguous.
        return None
    return urljoin(page, value)


def locate(page, cfg):
    selected, findings = [], []
    for selector in cfg["targets"]:
        found = [n for n, el in enumerate(page.elements) if all(el[key] == val for key, val in selector.items())]
        if len(found) != 1:
            findings.append({"state": "manual", "reason": "target_not_unique" if found else "target_not_found",
                             "context": "target_selector", **selector})
        elif found[0] not in selected:
            selected.append(found[0])
    if cfg["targets"]:
        return [page.elements[n] for n in selected], findings
    for el in page.elements:
        address = el["address"].strip()
        candidate = http_route(absolute_address(address, page.bases, cfg["click"])) if address else None
        looks_like_click = (candidate and cfg["click"] and candidate[:3] == cfg["click"][:3]
                            and cfg["urls"].path(candidate[3], cfg["click"][3]).state == "aligned"
                            and (candidate[3:] == cfg["click"][3:]
                                 or any(key in cfg["urls"].names("landing_page_lp") for key, _ in candidate[-1])))
        if el["marked"] or OFFER_LINK.match(address) or looks_like_click:
            selected.append(el)
    return selected, findings


def route_parameters(pairs, marker, service_names):
    params = {}
    for key, value in pairs:
        params.setdefault(key, []).append(value)
    lv, exit_values, landers = (params.get(key, []) for key in ("lv", "exit", "to_lander"))
    offer_values = [part for value in params.get("to_offer", []) for part in value.split("|")]
    if (len(lv) > 1 or (lv and marker == "offer_link_skip_funnel" and lv != ["offer"])
            or exit_values not in ([], ["1"]) or len(landers) > 1 or "to_path" in params
            or any(not POSITIVE.fullmatch(value) for value in offer_values)
            or (landers and (not POSITIVE.fullmatch(landers[0]) or not lv or lv[0] not in {"1", "2", "3", "4", "5"}))
            or (lv and lv[0] not in {"1", "2", "3", "4", "5", "offer"} and re.fullmatch(r"[+-]?\d+", lv[0]))):
        return None
    level = lv[0] if lv else ("offer" if marker == "offer_link_skip_funnel" else None)
    result = {"next": "offer" if level == "offer" else "level" if level in {"1", "2", "3", "4", "5"} else "next_level",
              "count_lander_click": not exit_values,
              "additional_parameters": [name for name in params if name not in service_names | ROUTING_PARAMETERS
                                        and NAME.fullmatch(name)]}
    if result["next"] == "level":
        result["level"] = level
    if landers:
        result["lander_position"] = landers[0]
    if offer_values:
        result["offer_positions"] = list(dict.fromkeys(offer_values))
    return result


def click_destination(destination, target, settings):
    field = "landing_page_lp"
    if destination[:3] != target[:3]:
        return Verdict("mismatch", "expected_binom_click_destination")
    path = settings.path(destination[3], target[3])
    if path.state != "aligned":
        return path
    expected = settings.parameter(target[-1], field, "1")
    actual = settings.parameter(destination[-1], field, "1")
    if expected.state != "aligned":
        if expected.reason != field + "_name_unverified":
            if destination[3:] != target[3:] and actual.state == "mismatch":
                return actual
            return Verdict("unknown", "saved_click_url_progress_unverified", expected.parameter)
        if destination[3] == target[3]:
            # The Click URL itself is the evidence. Never infer a reusable alias from its value.
            anchor = other_parameters(target[-1], frozenset())
            if anchor == other_parameters(destination[-1], frozenset()):
                return Verdict("aligned")
            pinned = {name for name, _ in target[-1]} - ROUTING_PARAMETERS
            for name in pinned:
                expected_values = [value for key, value in target[-1] if key == name]
                supplied_values = [value for key, value in destination[-1] if key == name]
                if supplied_values and supplied_values != expected_values:
                    return Verdict("mismatch", "expected_binom_click_parameters", name)
        if actual.state == "aligned":
            return Verdict("unknown", "saved_click_url_alias_unverified", actual.parameter)
        return actual
    if actual.state != "aligned":
        return actual
    required = other_parameters(target[-1], settings.names(field))
    if required - other_parameters(destination[-1], settings.names(field)):
        return Verdict("mismatch", "expected_binom_click_parameters")
    return actual


def transition(el, bases, cfg):
    address, raw = el["address"].strip(), el["raw_addresses"]
    if el["tag"] not in {"a", "area"} or el["dynamic"] or DYNAMIC in address or address.lower().startswith("javascript:"):
        return "manual", "transition_requires_runtime", None
    if len(raw) > 1:
        return "manual", "transition_attribute_ambiguous", None
    if not address or address.startswith("#"):
        return "mismatch", "offer_transition_missing", None
    marker = OFFER_LINK.match(address)
    service_names = cfg["urls"].names("landing_page_lp")
    if marker:
        suffix = address[marker.end():].split("#", 1)[0]
        if not raw or not raw[0].lstrip().startswith(marker[0]):
            return "manual", "encoded_offer_macro_substitution_unverified", None
        if suffix and suffix[0] not in "?&":
            return "mismatch", "offer_macro_not_a_complete_destination", None
        pairs = parse_qsl(suffix[1:], keep_blank_values=True) if suffix else []
        if any(k in service_names for k, _ in pairs):
            return "manual", "offer_macro_click_parameter_conflict", None
        kind = marker[1]
    else:
        other = re.search(r"\{[^}]+\}", address)
        if other and ("{" in address.split("?", 1)[0] or "offer_link" in other[0]):
            return "manual", "transition_address_unresolved", None
        if not cfg["click"]:
            return "manual", "saved_click_url_missing_or_invalid", None
        destination = http_route(absolute_address(address, bases, cfg["click"]))
        if destination is None:
            return "manual", "transition_address_unresolved", None
        verdict = click_destination(destination, cfg["click"], cfg["urls"])
        if verdict.state != "aligned":
            detail = {"parameter": verdict.parameter} if verdict.parameter else None
            return ("manual" if verdict.state == "unknown" else verdict.state), verdict.reason, detail
        pairs = destination[-1]
        kind = "click_url"
    if not cfg["v2"]:
        return "manual", "binom_version_unverified", None
    routing = route_parameters(pairs, kind, service_names)
    if routing is None:
        return "manual", "routing_parameters_unverified", None
    return "aligned", "binom_offer_transition", {"kind": kind, **routing}


def token_binding(literal, usage, cfg):
    name = literal[1:-1] if literal.startswith("{") else literal
    slot = name.removesuffix("_md5")
    if not cfg["v2"]:
        return "manual", "binom_version_unverified", None
    if usage == "php_post" and name != slot and (slot in SYSTEM or SLOT.fullmatch(slot)):
        return "mismatch", "php_md5_token_unavailable", None
    if name in SYSTEM:
        return "aligned", "binom_system_token", {"kind": "system"}
    if not SLOT.fullmatch(name):
        fields = cfg["mapping"].values()
        if any(row.get("placeholder") == literal for row in fields):
            return "manual", "source_macro_requires_binom_slot", {"kind": "source_macro"}
        if any(row.get("parameter") == name for row in fields):
            return "manual", "source_parameter_requires_binom_slot", {"kind": "source_parameter"}
        return "manual", "token_context_unverified", None
    if cfg["source_gap"]:
        return "manual", cfg["source_gap"], None
    field = cfg["mapping"].get(name, {})
    binding = {key: field[key] for key in ("parameter", "placeholder") if isinstance(field.get(key), str)}
    if not binding.get("parameter") or not binding.get("placeholder"):
        return ("mismatch" if cfg["source"]["complete"] else "manual",
                "source_mapping_absent" if cfg["source"]["complete"] else "source_mapping_unverified", binding)
    expected = cfg["expectations"].get(name, {})
    if any(binding.get("placeholder" if key == "macro" else key) != val for key, val in expected.items()):
        return "mismatch", "source_mapping_differs_from_expected", binding
    return "aligned", "source_mapping_observed", binding


def review(spec, filename=None, body=None):
    cfg = context(spec)
    result = {"provider_requests": 0, "external_writes": 0, "targets": [], "tokens": [], "findings": [],
              "checked_targets": 0, "mismatches": 0, "manual_reviews": 0, "coverage": "zero"}
    if not cfg:
        return result | {"state": "not_applicable", "reason": "direct_without_lander"}
    result["configuration"] = {"tracker_id": cfg["tracker_id"], "source_id": cfg["source_id"],
                               "binom_version": cfg["version"], "source": cfg["source"],
                               "sha256": digest({k: v for k, v in spec.items() if k != "file_ref"})}
    if cfg["urls"].evidence is not None:
        result["configuration"]["url_customization"] = cfg["urls"].evidence
    require(isinstance(filename, str) and isinstance(body, bytes), "lander_selected_file_required")
    if len(body) > MAX_LANDER_BYTES:
        return result | {"state": "invalid_material", "reason": "lander_file_size_limit"}
    result["artifact"] = {"name": filename, "sha256": sha256(body).hexdigest(), "size": len(body)}
    try:
        entry, content = root_page(filename, body)
        result["artifact"].update({"entry": entry, "entry_sha256": sha256(content).hexdigest()})
        page = Markup(decode_page(content))
    except ConnectorError as error:
        return result | {"state": "invalid_material", "reason": error.code, "findings": [{
            "state": "invalid_material", "file": result["artifact"].get("entry", filename),
            "context": "material", "reason": error.code,
        }]}
    except (ValueError, AssertionError):
        return result | {"state": "invalid_material", "reason": "lander_markup_unreadable"}
    elements, issues = locate(page, cfg)
    targets, tokens = result["targets"], result["tokens"]
    for el in elements:
        state, reason, detail = transition(el, page.bases, cfg)
        row = {"file": entry, "line": el["line"], "element_id": el["id"], "context": el["tag"],
               "attribute": el["attribute"], "state": state, "reason": reason,
               "routing": detail if state == "aligned" else None}
        if state != "aligned" and detail:
            row.update(detail)
        targets.append(row)
    for name, line, usage, element_id, attr in sorted(set(page.tokens), key=lambda row: (row[1], row[0], row[2], row[3] or "", row[4] or "")):
        state, reason, binding = token_binding(name, usage, cfg)
        row = {"file": entry, "line": line, "element_id": element_id, "context": usage, "attribute": attr,
               "token": name, "state": state, "reason": reason, "binding": binding}
        if expected := cfg["expectations"].get(name[1:-1]):
            row["expected"] = expected
        tokens.append(row)
    findings = [{"file": entry, "state": "manual", **row} for row in page.manual + issues]
    if cfg["source_gap"]:
        findings.append({"file": entry, "state": "manual", "context": "source_snapshot", "reason": cfg["source_gap"]})
    occurrences = {row["token"] for row in tokens}
    for name in cfg["expectations"]:
        if "{" + name + "}" not in occurrences:
            findings.append({"file": entry, "state": "manual", "context": "token_expectation",
                             "token": name, "reason": "expected_token_not_found_in_supported_context"})
    findings.extend(row for row in targets + tokens if row["state"] != "aligned")
    counts = Counter(row["state"] for row in findings)
    state = ("mismatch" if counts["mismatch"] else "manual" if counts["manual"] else
             "no_coverage" if not targets else "aligned")
    coverage = "zero" if not targets else "partial" if issues or any(r["state"] == "manual" for r in targets) else "complete"
    return result | {"state": state, "checked_targets": len(targets), "coverage": coverage, "findings": findings,
                     "mismatches": counts["mismatch"], "manual_reviews": counts["manual"]}


class LanderCheckService:
    def __init__(self, client):
        self.client = client

    def inspect(self, spec, local_file=None):
        require(isinstance(spec, dict), "lander_check_spec_invalid")
        if spec.get("mode") == "direct":
            require(local_file is None and "file_ref" not in spec, "lander_direct_must_not_include_file")
            return review(spec)
        require(operation_id(spec.get("tracker_id")) == self.client.profile.tracker_id, "lander_tracker_scope_mismatch")
        if local_file is not None:
            require("file_ref" not in spec, "lander_only_one_selected_file")
            return review(spec, local_file.name, bounded_file(local_file, MAX_LANDER_BYTES))
        objects = PrivateObjects(self.client)
        data = objects.get(spec.get("file_ref"))
        require(data["kind"] in {"file", "lander_input"}, "lander_closed_file_required")
        return review(spec, data["filename"], data["body"])
