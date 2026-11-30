"""Bounded, explicit report collections. Standard provider reads never use this store as a cache."""

import json
import os
import re
import tempfile
from collections import Counter
from datetime import datetime
from decimal import Decimal, InvalidOperation

from cryptography.fernet import InvalidToken

from .errors import ConnectorError
from .report_summary import summarize_leaf_rows
from .reports import (
    MAX_REPORT_LEVELS,
    REPORT_FILTER_FIELDS,
    declared_report_body,
    report_params,
    report_scope,
)
from .security import operation_id
from .state import digest, now

MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024


def hierarchy(rows, groupings, *, complete=False):
    """Rebuild preorder paths from ALL preceding rows, including parents on earlier pages."""
    stack, seen, result = [], set(), []
    for row in rows:
        if not isinstance(row, dict):
            raise ConnectorError("report_hierarchy_invalid")
        level = row.get("level")
        if type(level) is int:
            level = str(level)
        if (not isinstance(level, str) or not re.fullmatch(r"[1-9]", level)
                or int(level) > MAX_REPORT_LEVELS
                or int(level) > len(groupings) or int(level) > len(stack) + 1
                or not isinstance(row.get("name"), str)):
            raise ConnectorError("report_hierarchy_invalid")
        depth = int(level)
        stack = stack[:depth - 1] + [row["name"]]
        key = tuple(stack)
        if key in seen:
            raise ConnectorError("report_hierarchy_invalid")
        seen.add(key)
        result.append({"level": depth, "dimensions": dict(zip(groupings, stack, strict=False)),
                       "metrics": {k: v for k, v in row.items()
                                   if k not in {"name", "level", "mark", "marked_at"}}})
    if complete and result:
        if result[-1]["level"] != len(groupings) or any(
                a["level"] < len(groupings) and b["level"] <= a["level"]
                for a, b in zip(result, result[1:], strict=False)):
            raise ConnectorError("report_hierarchy_invalid")
    return result


def collection_scope(parameters):
    return report_scope(parameters) | {
        "campaign_ids": sorted(value for key, value in parameters if key == "ids[]"),
        "filters": {key: value for key, value in parameters if key in REPORT_FILTER_FIELDS},
    }


class ReportService:
    def __init__(self, client):
        self.client = client
        self.store = client.state

    def _path(self, collection_id):
        return self.store.root / "collections" / (operation_id(collection_id) + ".fernet")

    def _load(self, collection_id):
        path = self._path(collection_id)
        try:
            with path.open("rb") as stream:
                content = stream.read(MAX_PLAINTEXT_BYTES * 2 + 1)
        except FileNotFoundError:
            return None
        except OSError:
            raise ConnectorError("report_collection_unavailable") from None
        try:
            if len(content) > MAX_PLAINTEXT_BYTES * 2:
                raise ValueError()
            data = json.loads(self.store.cipher().decrypt(content))
            if not isinstance(data, dict):
                raise ValueError()
        except (InvalidToken, ValueError, TypeError):
            raise ConnectorError("report_collection_invalid") from None
        if (data.get("version") != 1 or data.get("id") != operation_id(collection_id)
                or data.get("origin") != self.client.profile.origin
                or data.get("tracker_id") != self.client.profile.tracker_id):
            raise ConnectorError("report_collection_binding_mismatch")
        if not self.client.profile.legacy and data.get("profile_binding") != digest(self.client.profile.binding):
            raise ConnectorError("report_collection_binding_mismatch")
        return data

    def _save(self, data):
        path = self._path(data["id"])
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_PLAINTEXT_BYTES:
            raise ConnectorError("report_collection_size_limit")
        encrypted = self.store.cipher().encrypt(body)
        fd, name = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(encrypted)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(name, 0o600)
            os.replace(name, path)
        except OSError:
            raise ConnectorError("report_collection_save_failed") from None
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def _summary(self, data, *, normalized=None):
        complete = data["state"] == "complete"
        if normalized is None:
            normalized = hierarchy(data["rows"], data["groupings"], complete=True) if complete else []
        return {"collection_id": data["id"], "source": "binom", "origin": data["origin"],
                "http_method": data.get("http_method", "GET"),
                "tracker_id": data["tracker_id"], "scope": data["parameters"],
                "coverage": "all_observed_pages" if complete else "partial",
                "reason": data.get("reason"), "consistency": "not_snapshot_isolated",
                "date_boundary_semantics": "unverified", "event_semantics": "not_assumed",
                "attribution": "raw selected campaigns; cross_campaign_overlap_not_resolved",
                "raw_row_count": len(data["rows"]), "total_count": data["total_count"],
                "leaf_row_count": sum(r["level"] == len(data["groupings"]) for r in normalized),
                "level_counts": dict(Counter(str(r["level"]) for r in normalized)),
                "totals": data["totals"], "pages": len(data["pages"]),
                "next_offset": len(data["rows"]), "created_at": data["created_at"],
                "fetched_at": data["updated_at"], "fresh": False,
                "storage": "encrypted_local_collection; explicit historical snapshot",
                **({"contract_sha256": data["contract_sha256"]} if "contract_sha256" in data else {}),
                **report_scope(data["parameters"])}

    def find(self, campaign_ids, groupings, *, date_from, date_to, timezone, time_basis=None, filters=None, limit=5):
        """Find exact historical scopes in this profile's existing encrypted collection directory."""
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ConnectorError("invalid_report_lookup_limit")
        if not self.client.profile.tracker_id:
            raise ConnectorError("tracker_binding_required")
        parameters = report_params(campaign_ids, groupings, date_from=date_from, date_to=date_to,
                                   timezone=timezone, http_method="POST", filters=filters,
                                   time_basis=None if time_basis == "tracker_default" else time_basis)
        scope = collection_scope(parameters)
        try:
            files = tuple((self.store.root / "collections").iterdir())
        except FileNotFoundError:
            files = ()
        except OSError:
            raise ConnectorError("report_collection_unavailable") from None
        matches, unreadable = [], 0
        for path in files:
            if path.suffix != ".fernet":
                continue
            try:
                if operation_id(path.stem) != path.stem:
                    continue
                data = self._load(path.stem)
            except ConnectorError as exc:
                if exc.code in {"report_collection_binding_mismatch", "invalid_operation_id"}:
                    continue
                if exc.code not in {"report_collection_invalid", "report_collection_unavailable"}:
                    raise
                unreadable += 1
                continue
            if data is None:
                continue
            try:
                if collection_scope(data["parameters"]) != scope:
                    continue
                fetched = data["updated_at"]
                observed = datetime.fromisoformat(fetched or data["created_at"])
                if observed.utcoffset() is None:
                    raise ValueError()
                state = data["state"]
            except (KeyError, TypeError, ValueError):
                unreadable += 1
                continue
            coverage = "partial"
            if state == "complete":
                try:
                    if (data["groupings"] != scope["groupings"] or not isinstance(data["rows"], list)
                            or data["total_count"] != len(data["rows"]) or not isinstance(data["totals"], dict)):
                        raise ValueError()
                    coverage = self._summary(data)["coverage"]
                except (ConnectorError, KeyError, TypeError, ValueError):
                    state = "invalid"
            if state not in {"complete", "pending", "limited"}:
                state, coverage = "invalid", "invalid"
            matches.append((observed, {"collection_id": data["id"], "state": state,
                                       "coverage": coverage, "fetched_at": fetched}))
        matches.sort(key=lambda pair: (pair[0], pair[1]["collection_id"]), reverse=True)
        results = [item for _, item in matches]
        latest = next((item["collection_id"] for item in results if item["state"] == "complete"), None)
        return {"scope": scope, "matches": results[:limit], "matching_collections": len(results),
                "latest_complete_collection_id": latest, "unreadable_collections": unreadable,
                "fresh": False, "provider_requests": 0}

    def collect(self, grant_id, collection_id, campaign_ids, groupings, *, date_from, date_to,
                timezone, page_size=200, max_pages=50, max_rows=20000, sort_column="clicks",
                sort_type="desc", resume=False, http_method="GET", filters=None, time_basis=None):
        collection_id, grant_id = operation_id(collection_id), operation_id(grant_id)
        params = report_params(campaign_ids, groupings, date_from=date_from, date_to=date_to,
                               timezone=timezone, limit=page_size, sort_column=sort_column,
                               sort_type=sort_type, filters=filters, http_method=http_method, time_basis=time_basis)
        if (type(max_pages) is not int or not 1 <= max_pages <= 100
                or type(max_rows) is not int or not 1 <= max_rows <= 20000 or type(resume) is not bool):
            raise ConnectorError("invalid_report_scope")
        if not self.client.profile.tracker_id:
            raise ConnectorError("tracker_binding_required")
        intent = {"parameters": params, "max_pages": max_pages, "max_rows": max_rows, "grant_id": grant_id}
        # Existing GET collection hashes remain valid; an explicit POST transport is bound to its intent.
        if http_method != "GET":
            intent["http_method"] = http_method
        intent_hash = digest(intent)
        kwargs = dict(date_from=date_from, date_to=date_to, timezone=timezone, limit=page_size,
                      sort_column=sort_column, sort_type=sort_type, http_method=http_method,
                      filters=filters, time_basis=time_basis)
        with self.store.session() as session:
            data = self._load(collection_id)
            if data and data["intent_hash"] != intent_hash:
                raise ConnectorError("report_collection_scope_conflict")
            if data and data["state"] in {"complete", "limited"}:
                return self._summary(data)
            if data and data["state"] == "invalid":
                raise ConnectorError("report_collection_invalidated")
            if data and not resume:
                raise ConnectorError("report_collection_resume_required")
            grant = session.grant(grant_id)
            self.client.check_scoped_report(session, grant_id, params, http_method)
            if data and not self.client.profile.legacy and data.get("contract_sha256") != grant["contract_sha256"]:
                raise ConnectorError("api_contract_grant_mismatch")
            if http_method == "POST":
                # Refuse a method or time basis absent in the pinned contract before fetching identity.
                sha = grant.get("contract_sha256")
                declared_report_body(params, sha, catalog=(
                    self.client.catalog(sha) if not self.client.profile.legacy else None
                ))
            if not data:
                data = {"version": 1, "id": collection_id, "origin": self.client.profile.origin,
                        "tracker_id": self.client.profile.tracker_id, "intent_hash": intent_hash,
                        "parameters": params, "groupings": groupings, "state": "pending",
                        "http_method": http_method,
                        "rows": [], "pages": [], "totals": None, "total_count": None,
                        "created_at": now().isoformat(), "updated_at": None}
                if not self.client.profile.legacy:
                    data["profile_binding"] = digest(self.client.profile.binding)
                    data["contract_sha256"] = grant["contract_sha256"]
                self._save(data)
            self.client.identity(grant_id, _session=session)
            try:
                if data["pages"]:
                    first = self.client.campaign_report(grant_id, campaign_ids, groupings,
                                                        offset=0, _session=session, **kwargs)
                    if digest(first["rows"]) != data["pages"][0]["rows_hash"] or first["totals"] != data["totals"]:
                        raise ConnectorError("report_collection_drift")
                while len(data["pages"]) < max_pages:
                    report = self.client.campaign_report(grant_id, campaign_ids, groupings,
                        offset=len(data["rows"]), _session=session, **kwargs)
                    if data["pages"] and (report["total_count"] != data["total_count"]
                                          or report["totals"] != data["totals"]):
                        raise ConnectorError("report_collection_drift")
                    if len(data["rows"]) + len(report["rows"]) > max_rows:
                        data.update(state="limited", reason="row_limit")
                        self._save(data)
                        return self._summary(data)
                    combined = data["rows"] + report["rows"]
                    hierarchy(combined, groupings, complete=not report["has_more"])
                    data.update(rows=combined, totals=report["totals"], total_count=report["total_count"],
                                updated_at=report["fetched_at"])
                    data["pages"].append({"offset": report["offset"], "rows": len(report["rows"]),
                                           "rows_hash": digest(report["rows"]),
                                           "fetched_at": report["fetched_at"]})
                    if not report["has_more"]:
                        data["state"] = "complete"
                    self._save(data)
                    if data["state"] == "complete":
                        return self._summary(data)
                data.update(state="limited", reason="page_limit")
                self._save(data)
                return self._summary(data)
            except ConnectorError as exc:
                if exc.code in {"report_collection_drift", "report_hierarchy_invalid"}:
                    data.update(state="invalid", reason=exc.code)
                    self._save(data)
                raise

    def read(self, collection_id, *, where=None, limit=50, offset=0, sort_column="clicks",
             sort_type="desc", level=None, summary=None):
        data = self._load(collection_id)
        if data is None:
            raise ConnectorError("report_collection_not_found")
        if data["state"] != "complete":
            details = {"reason": data.get("reason") or data["state"]} if summary is not None else {}
            raise ConnectorError("report_collection_incomplete", **details)
        if summary is not None:
            if where or (limit, offset, sort_column, sort_type, level) != (50, 0, "clicks", "desc", None):
                raise ConnectorError("report_summary_use_embedded_selection")
            groups = data["groupings"]
            normalized = hierarchy(data["rows"], groups, complete=True)
            scope = report_scope(data["parameters"])
            summary = summarize_leaf_rows(
                (row for row in normalized if row["level"] == len(groups)), groups, summary,
                window=(scope["date_from"], scope["date_to"]),
            )
            where_campaign = summary["where"].get("campaign")
            if where_campaign is not None and not any(
                row["dimensions"].get("campaign") == where_campaign for row in normalized
            ):
                raise ConnectorError("report_summary_scope_outside_source", dimension="campaign")
            return {
                "source": "binom", "source_report": {"collection_id": data["id"], "tracker_id": data["tracker_id"]},
                "source_scope": {"campaign_ids": [value for key, value in data["parameters"] if key == "ids[]"],
                                 "filters": {key: value for key, value in data["parameters"]
                                             if key in REPORT_FILTER_FIELDS}},
                **scope, "coverage": "all_observed_pages", "fetched_at": data["updated_at"], "fresh": False,
                "drill_down": {"collection_id": data["id"], "level": len(groups)},
                **summary,
            }
        if (type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0
                or sort_type not in {"asc", "desc"} or not isinstance(sort_column, str)):
            raise ConnectorError("invalid_page")
        level = len(data["groupings"]) if level is None else level
        if type(level) is not int or not 1 <= level <= len(data["groupings"]):
            raise ConnectorError("invalid_report_level")
        where = {} if where is None else where
        if (not isinstance(where, dict) or not set(where) <= set(data["groupings"][:level])
                or any(not isinstance(v, str) for v in where.values())):
            raise ConnectorError("invalid_report_filter")
        normalized = hierarchy(data["rows"], data["groupings"], complete=True)
        columns = set(data["totals"] or {}) | {k for r in normalized for k in r["metrics"]}
        if sort_column not in columns | set(data["groupings"][:level]) | {"clicks"}:
            raise ConnectorError("invalid_report_sort")
        rows = [r for r in normalized if r["level"] == level
                and all(r["dimensions"].get(k) == v for k, v in where.items())]
        present, missing = [], []
        for row in rows:
            if sort_column in data["groupings"][:level]:
                value = row["dimensions"][sort_column]
            else:
                value = row["metrics"].get(sort_column)
                if value is None:
                    missing.append(row)
                    continue
                try:
                    if isinstance(value, bool) or not isinstance(value, (str, int)):
                        raise ValueError()
                    value = Decimal(value)
                    if not value.is_finite():
                        raise ValueError()
                except (InvalidOperation, ValueError):
                    raise ConnectorError("invalid_numeric_sort") from None
            present.append((value, row))
        selected = [r for _, r in sorted(present, key=lambda pair: pair[0], reverse=sort_type == "desc")]
        selected += missing
        page_rows = selected[offset:offset + limit]
        return self._summary(data, normalized=normalized) | {"rows": page_rows,
                    "matching_rows": len(selected), "offset": offset,
                    "next_offset": offset + len(page_rows),
                    "has_more": offset + limit < len(selected), "selected_level": level,
                    "where": where, "provider_requests": 0,
                    "totals_scope": "whole_collection; not filtered subset; not an extra data row"}
