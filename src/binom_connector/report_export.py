"""Export a complete saved report to the selected profile's local CSV directory."""

import csv
import os
from pathlib import Path

from .analysis import ReportService, hierarchy
from .codec import dumps
from .errors import ConnectorError
from .export_files import export_directory, publish_new_export
from .reports import report_scope
from .security import operation_id


def _export_path(report: ReportService, collection_id: str) -> Path:
    try:
        directory = export_directory(report.store.root, invalid_code="report_export_directory_invalid")
    except (OSError, RuntimeError):
        raise ConnectorError("report_export_directory_unavailable") from None
    return directory / f"{collection_id}.csv"


def _metric_headers(groupings, names):
    """Retain metric names when possible and keep the report path columns unambiguous."""
    used = set(groupings).union(names)
    aliases = {}
    for name in names:
        if name not in groupings:
            continue
        alias = f"metric:{name}"
        while alias in used:
            alias = f"metric:{alias}"
        aliases[name] = alias
        used.add(alias)
    return aliases


def _cell(value):
    if value is None or isinstance(value, str):
        return value
    return dumps(value)


def _write_csv(path, groupings, leaves, metrics, aliases):
    try:
        with publish_new_export(path, mode="w", encoding="utf-8", newline="", prefix=".pending-report-") as pending:
            writer = csv.writer(pending, quoting=csv.QUOTE_NOTNULL)
            writer.writerow([*groupings, *(aliases.get(name, name) for name in metrics)])
            for leaf in leaves:
                writer.writerow([
                    *(leaf["dimensions"][group] for group in groupings),
                    *(_cell(leaf["metrics"].get(name)) for name in metrics),
                ])
    except FileExistsError:
        raise ConnectorError("report_export_already_exists") from None
    except (OSError, UnicodeError, csv.Error):
        raise ConnectorError("report_export_failed") from None


def export_report(report: ReportService, collection_id: str) -> dict:
    """Write saved leaves as UTF-8 CSV and return metadata from the original collection.

    The profile owns the destination, derived solely from the collection UUID.
    Unquoted empty cells represent missing or null values. An empty string is quoted.
    """
    collection_id = operation_id(collection_id)
    data = report._load(collection_id)
    if data is None:
        raise ConnectorError("report_collection_not_found")
    if data["state"] != "complete":
        raise ConnectorError("report_collection_incomplete", reason=data.get("reason") or data["state"])

    path = _export_path(report, collection_id)
    if os.path.lexists(path):
        raise ConnectorError("report_export_already_exists")

    groupings = data["groupings"]
    leaves, names = [], set()
    for row in hierarchy(data["rows"], groupings, complete=True):
        if row["level"] == len(groupings):
            leaves.append(row)
            names.update(row["metrics"])
    metrics = sorted(names)
    aliases = _metric_headers(groupings, metrics)
    metadata = report_scope(data["parameters"])
    receipt = {
        "destination": str(path),
        "collection_id": collection_id,
        "rows_written": len(leaves),
        "coverage": "all_observed_pages",
        "totals": data["totals"],
        "totals_scope": "whole_collection",
        **metadata,
        "http_method": data.get("http_method", "GET"),
        "fetched_at": data["updated_at"],
        "fresh": False,
        "provider_requests": 0,
        **({"metric_columns": aliases} if aliases else {}),
    }
    _write_csv(path, groupings, leaves, metrics, aliases)
    return receipt
