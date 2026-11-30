"""Summarize additive metrics from complete saved report leaves."""

import re
from collections import defaultdict
from datetime import date
from decimal import Decimal, DecimalException, Inexact, localcontext
from operator import eq, gt

from .errors import ConnectorError

MONEY = frozenset({"cost", "revenue"})
CONDITIONS = {"eq": eq, "gt": gt}
EVENT = re.compile(r"event_(?:[1-9]|[12][0-9]|30)")
TOKEN = re.compile(r"token_[0-9]+")
LITERAL_MACRO = re.compile(r"\{[^{}]+\}")


def numeric(value, *, metric, condition=False):
    code = "report_summary_condition_invalid" if condition else "report_summary_metric_invalid"
    try:
        if type(value) not in (str, int, Decimal):
            raise ValueError
        amount = Decimal(value)
        if not amount.is_finite():
            raise ValueError
        if not condition and metric not in MONEY and (amount < 0 or amount != amount.to_integral_value()):
            raise ValueError
        return amount
    except (DecimalException, ValueError):
        raise ConnectorError(code, metric=metric) from None


def distinct_fields(value, allowed, code):
    if (not isinstance(value, list) or not value or not all(isinstance(key, str) and allowed(key) for key in value)
            or len(value) != len(set(value))):
        raise ConnectorError(code)
    return value


def summary_options(spec, dimensions, metric_labels):
    if not isinstance(spec, dict) or set(spec) - {
        "where", "group_by", "metrics", "having", "sort_column", "sort_type", "limit", "offset",
    }:
        raise ConnectorError("report_summary_spec_invalid")
    where = spec.get("where", {})
    if not isinstance(where, dict) or not where.keys() <= set(dimensions) or any(
        not isinstance(value, str) for value in where.values()
    ):
        raise ConnectorError("report_summary_dimension_unavailable")
    default_groups = [key for key in dimensions if key != "days"] or list(dimensions)
    groups = distinct_fields(spec.get("group_by", default_groups), dimensions.__contains__,
                             "report_summary_dimension_unavailable")

    def additive(key):
        return key in MONEY or key == "clicks" or key in metric_labels or EVENT.fullmatch(key) is not None

    metrics = distinct_fields(spec.get("metrics", ["clicks", "cost", "revenue"]), additive,
                              "report_summary_metric_not_additive")
    sort_column, sort_type = spec.get("sort_column", "clicks"), spec.get("sort_type", "desc")
    if not isinstance(sort_column, str) or (sort_column not in groups and not additive(sort_column)):
        raise ConnectorError("report_summary_sort_invalid")
    limit, offset = spec.get("limit", 50), spec.get("offset", 0)
    if (type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0
            or sort_type not in ("asc", "desc")):
        raise ConnectorError("invalid_page")
    having = []
    terms = spec.get("having", [])
    if not isinstance(terms, list):
        raise ConnectorError("report_summary_condition_invalid")
    for term in terms:
        if (not isinstance(term, dict) or term.keys() != {"metric", "op", "value"}
                or not isinstance(term["metric"], str) or not additive(term["metric"])
                or term["op"] not in ("eq", "gt")):
            raise ConnectorError("report_summary_condition_invalid")
        key = term["metric"]
        having.append((key, CONDITIONS[term["op"]], numeric(term["value"], metric=key, condition=True)))
    return where, groups, metrics, having, sort_column, sort_type, limit, offset


def unbound_tokens(dimensions, token_fields):
    return any(not dimensions[key] or LITERAL_MACRO.fullmatch(dimensions[key]) for key in token_fields)


def add_metrics(rows, keys):
    totals = {}
    for key in keys:
        values = [row.get(key) for row in rows]
        totals[key] = None if None in values else sum(values, Decimal(0))
    return totals


def project(totals, metrics):
    result = {}
    for key in metrics:
        value = totals[key]
        if value is None:
            result[key] = None
        else:
            result[key] = str(value) if key in MONEY else int(value)
    return result


def pick_rows(rows, dimensions, where, group_by, keys):
    groups = defaultdict(list)
    token_fields = tuple(key for key in dimensions if TOKEN.fullmatch(key))
    source_count = source_unbound = selected_count = selected_unbound = 0
    group_unbound = defaultdict(int)
    for row in rows:
        dims = row["dimensions"]
        if not all(isinstance(dims.get(key), str) for key in dimensions):
            raise ConnectorError("report_summary_leaf_shape_invalid")
        unbound = row["unbound"] if "unbound" in row else unbound_tokens(dims, token_fields)
        source_count += 1
        source_unbound += int(unbound)
        if any(dims[key] != value for key, value in where.items()):
            continue
        selected_count += 1
        selected_unbound += int(unbound)
        group = tuple(dims[key] for key in group_by)
        group_unbound[group] += int(unbound)
        metrics = row["metrics"]
        groups[group].append({key: None if metrics.get(key) is None else numeric(metrics[key], metric=key)
                              for key in keys})
    coverage = {"source_leaf_rows": source_count, "source_unbound_rows": source_unbound,
                "selected_leaf_rows": selected_count, "selected_unbound_rows": selected_unbound}
    return groups, group_unbound, coverage


def filter_groups(grouped, unbound, ordered_keys, options):
    _, group_by, metrics, having, sort_column, sort_type, limit, offset = options
    matches = []
    unknown_groups = 0
    for key in ordered_keys:
        sums = grouped[key]
        if any(sums[field] is not None and not test(sums[field], value) for field, test, value in having):
            continue
        if any(sums[field] is None for field, _, _ in having):
            unknown_groups += 1
        else:
            matches.append(key)
    matching_totals = add_metrics([grouped[key] for key in matches], metrics)
    if sort_column in group_by:
        position = group_by.index(sort_column)
        matches.sort(key=lambda key: key[position], reverse=sort_type == "desc")
    else:
        known = [key for key in matches if grouped[key][sort_column] is not None]
        missing = [key for key in matches if grouped[key][sort_column] is None]
        matches = sorted(known, key=lambda key: grouped[key][sort_column], reverse=sort_type == "desc") + missing
    page = matches[offset:offset + limit]
    return {
        "matching_groups": len(matches), "unknown_condition_groups": unknown_groups,
        "matching_totals": project(matching_totals, metrics),
        "rows": [{"dimensions": dict(zip(group_by, key, strict=True)), "metrics": project(grouped[key], metrics),
                  **({"unbound_rows": unbound[key]} if unbound[key] else {})} for key in page],
        "offset": offset, "next_offset": offset + len(page), "has_more": offset + len(page) < len(matches),
    }


def summarize_leaf_views(rows, dimensions, specs, *, metric_labels=(), window=None):
    """Share exact leaf selection and aggregation across independently filtered pages."""
    options = [summary_options(spec, dimensions, metric_labels) for spec in specs]
    if not options or any(option[:3] != options[0][:3] for option in options):
        raise ConnectorError("report_summary_views_require_shared_scope")
    where, group_by, metrics = options[0][:3]
    if window and "days" in where:
        day = where["days"]
        try:
            valid = date.fromisoformat(day).isoformat() == day
        except ValueError:
            valid = False
        if not valid or not window[0][:10] <= day <= window[1][:10]:
            raise ConnectorError("report_summary_scope_outside_source", dimension="days")
    keys = set(metrics)
    for _, _, _, having, sort_column, *_ in options:
        keys.update(key for key, _, _ in having)
        if sort_column not in group_by:
            keys.add(sort_column)
    buckets, unbound, coverage = pick_rows(rows, dimensions, where, group_by, keys)
    try:
        with localcontext() as context:
            context.prec = max(64, context.prec)
            context.traps[Inexact] = True
            grouped = {key: add_metrics(values, keys) for key, values in buckets.items()}
            selected_totals = add_metrics(list(grouped.values()), metrics)
            ordered_keys = sorted(grouped)
            views = [filter_groups(grouped, unbound, ordered_keys, option) for option in options]
    except DecimalException:
        raise ConnectorError("report_summary_numeric_precision") from None

    common = {
        "mode": "summary", "where": where, "group_by": group_by, **coverage,
        "selected_groups": len(grouped), "selected_totals": project(selected_totals, metrics), "provider_requests": 0,
    }
    return common, views


def summarize_leaf_rows(rows, dimensions, spec, *, metric_labels=(), window=None):
    """Select dimensions, sum whole-window groups, then filter and paginate the sums."""
    common, (view,) = summarize_leaf_views(rows, dimensions, [spec], metric_labels=metric_labels, window=window)
    return common | view
