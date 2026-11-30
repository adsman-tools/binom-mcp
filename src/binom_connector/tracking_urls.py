"""Compare Binom V2 tracking addresses against tracker-bound URL settings."""

import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import parse_qsl, urlsplit

from .errors import ConnectorError

URL_CUSTOMIZATION = "get_v1_get_url_customization"
DEFAULT_NAMES = {"campaign_key": "key", "landing_page_lp": "lp", "postback_cnv_id": "cnv_id"}
PARAMETER = re.compile(r"[A-Za-z0-9_.-]{1,80}")
PATH = re.compile(r"[A-Za-z0-9_.~-]+(?:/[A-Za-z0-9_.~-]+)*/?")


def http_route(url):
    if not isinstance(url, str) or not url or "\\" in url or any(ord(c) <= 32 for c in url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme in {"http", "https"} and parsed.hostname and parsed.username is None and parsed.password is None:
            port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
            return parsed.scheme, parsed.hostname, port, parsed.path or "/", parse_qsl(parsed.query, keep_blank_values=True)
    except ValueError:
        pass
    return None


def click_path(value):
    if not isinstance(value, str):
        return None
    path = value.removeprefix("/")
    if PATH.fullmatch(path) and all(part not in {".", ".."} for part in path.rstrip("/").split("/")):
        return "/" + path
    return None


def observed(value):
    try:
        return datetime.fromisoformat(value).utcoffset() is not None
    except (TypeError, ValueError):
        return False


def settings_snapshot(tracker_id, body, receipt):
    """Keep the declared fields and one receipt. This never stores a tracking URL."""
    keys = (*DEFAULT_NAMES, "click_path", "click_aliases")
    return {
        "tracker_id": tracker_id, "observed_at": receipt.get("fetched_at"), "source_ref": URL_CUSTOMIZATION,
        "request_id": receipt.get("request_id"), "settings": {k: body[k] for k in keys if k in body}
        if isinstance(body, dict) else {},
    }


def read_url_settings(tracker_id, reader):
    try:
        body, receipt = reader(URL_CUSTOMIZATION)
    except ConnectorError as error:
        return {"tracker_id": tracker_id, "error_code": error.code}
    return settings_snapshot(tracker_id, body, receipt)


@dataclass(frozen=True)
class Verdict:
    state: str
    reason: str | None = None
    parameter: str | None = None
    value: str | None = None


class UrlSettings:
    def __init__(self, snapshot=None, tracker_id=None):
        self.evidence = None
        self.aliases = {}
        self.paths = frozenset({"/click"})
        self.paths_complete = False
        if snapshot is None:
            return
        if not isinstance(snapshot, dict) or snapshot.get("tracker_id") != tracker_id or tracker_id is None:
            self.evidence = {"state": "unknown", "reason": "url_customization_tracker_mismatch"}
            return
        if not observed(snapshot.get("observed_at")) or not (
            isinstance(snapshot.get("source_ref"), str) and snapshot["source_ref"].strip()
        ) or not isinstance(snapshot.get("settings"), dict):
            self.evidence = {"state": "unknown", "reason": "url_customization_evidence_unavailable"}
            return
        values = snapshot["settings"]
        for field, default in DEFAULT_NAMES.items():
            alias = values.get(field)
            if (isinstance(alias, str) and PARAMETER.fullmatch(alias)
                    and alias not in (set(DEFAULT_NAMES.values()) - {default})
                    and sum(values.get(key) == alias for key in DEFAULT_NAMES) == 1):
                self.aliases[field] = alias
        path = click_path(values.get("click_path"))
        aliases = values.get("click_aliases")
        aliases = [click_path(item) for item in aliases] if isinstance(aliases, list) else [None]
        self.paths = self.paths.union(filter(None, [path, *aliases]))
        self.paths_complete = path is not None and None not in aliases
        observed_fields = sorted(self.aliases)
        if path is not None:
            observed_fields.append("click_path")
        if None not in aliases:
            observed_fields.append("click_aliases")
        self.evidence = {key: snapshot[key] for key in ("tracker_id", "observed_at", "source_ref", "request_id")
                         if isinstance(snapshot.get(key), str)}
        self.evidence.update(state="observed" if len(observed_fields) == len(DEFAULT_NAMES) + 2
                             else "partial", observed_fields=observed_fields)

    def names(self, field, observed_name=None):
        return frozenset(filter(None, (DEFAULT_NAMES[field], self.aliases.get(field), observed_name)))

    def parameter(self, pairs, field, expected=None, *, observed_name=None):
        values = [(key, value) for key, value in pairs if key in self.names(field, observed_name)]
        if not values:
            if pairs and field not in self.aliases and observed_name in (None, DEFAULT_NAMES[field]):
                return Verdict("unknown", field + "_name_unverified", DEFAULT_NAMES[field])
            return Verdict("mismatch", field + "_missing", DEFAULT_NAMES[field])
        key, value = values[0]
        if any(not item for _, item in values):
            return Verdict("mismatch", field + "_empty", key)
        if any(item != value for _, item in values):
            return Verdict("mismatch", field + "_conflicting", key)
        if expected is not None and value != expected:
            return Verdict("mismatch", field + "_value_mismatch", key)
        if len(values) != 1:
            return Verdict("unknown", field + "_ambiguous", key)
        return Verdict("aligned", parameter=key, value=value)

    def path(self, candidate, anchor):
        if candidate == anchor or (anchor in self.paths and candidate in self.paths):
            return Verdict("aligned")
        if self.paths_complete:
            return Verdict("mismatch", "binom_click_path_mismatch")
        return Verdict("unknown", "binom_click_path_unverified")


def campaign_address(url, host, key, settings, *, reference=None):
    route = http_route(url)
    if route is None or "#" in url:
        return Verdict("mismatch", "campaign_url_invalid")
    if route[:3] != ("https", host, 443):
        return Verdict("mismatch", "campaign_destination_mismatch")
    if not isinstance(key, str) or not key:
        return Verdict("unknown", "campaign_key_value_unavailable")
    verdict = settings.parameter(route[-1], "campaign_key", key)
    if verdict.state != "aligned" or reference is None:
        return verdict
    path = settings.path(route[3], reference[3])
    return verdict if path.state == "aligned" else path


def other_parameters(pairs, service_names):
    return Counter((name, value) for name, value in pairs if name not in service_names)
