"""Evaluate reported stack usage without treating estimates as proven bounds."""

import logging
from collections import Counter, defaultdict

LOGGER = logging.getLogger(__name__)


def _reachable(root, edges):
    """Return reachable addresses and whether a cycle was encountered."""
    seen, active = set(), set()
    cycle = False
    pending = [(root, False)]
    while pending:
        node, leaving = pending.pop()
        if leaving:
            active.remove(node)
        elif node in active:
            cycle = True
        elif node not in seen:
            seen.add(node)
            active.add(node)
            pending.append((node, True))
            pending.extend((child, False) for child in edges[node])
    return seen, cycle


def evaluate(report, requests):
    """Return flat per-function metrics and budget or request errors.

    Diagnostics count distinct symbols in the caller and callee graphs.
    A complete flag only describes known gaps in the exported graph.
    """
    symbols = {item["address"]: item for item in report.get("functions", [])}
    names = defaultdict(list)
    forward, reverse = defaultdict(set), defaultdict(set)
    for address, symbol in symbols.items():
        names[symbol["name"]].append(address)
        for call in symbol.get("callees", []):
            if "to" in call:
                forward[address].add(call["to"])
                reverse[call["to"]].add(address)

    metrics, errors = {}, []
    requested = [entry.partition(":::") for entry in requests]
    counts = Counter(name for name, _, _ in requested)
    for name, separator, raw_limit in requested:
        if not name or counts[name] != 1:
            errors.append(f"Invalid or duplicate function: {name!r}")
            continue
        try:
            limit = int(raw_limit) if separator else None
            if limit is not None and limit <= 0:
                raise ValueError
        except ValueError:
            errors.append(f"Invalid stack limit for {name}: {raw_limit!r}")
            continue
        entry = report.get("stack_report", {}).get(name)
        if entry is None or len(names[name]) != 1:
            errors.append(f"Missing or ambiguous stack report for {name}")
            continue
        root = names[name][0]
        descendants, down_cycle = _reachable(root, forward)
        ancestors, up_cycle = _reachable(root, reverse)
        nodes = descendants | ancestors
        known = [symbols[node] for node in nodes if node in symbols]
        missing = len(nodes - symbols.keys()) + sum(
            not isinstance(symbol.get("stack_size"), int) for symbol in known
        )
        unresolved = sum(
            bool(symbol.get("performs_indirect_call"))
            or any(call.get("dynamic") or call.get("to") not in symbols
                   for call in symbol.get("callees", []))
            for symbol in known
        )
        unbounded = sum(symbol.get("stack_qualifiers") == "dynamic" for symbol in known)
        cycle = down_cycle or up_cycle
        complete = not (missing or unresolved or unbounded or cycle)
        usage = entry["max_static_stack_size"]
        values = {
            "stack_usage_bytes": usage,
            "stack_missing_sizes": missing,
            "stack_unresolved_calls": unresolved,
            "stack_unbounded_sizes": unbounded,
            "stack_cycle_detected": cycle,
            "stack_analysis_complete": complete,
        }
        if limit is not None:
            values.update(stack_limit_bytes=limit, stack_reserve_bytes=limit - usage,
                          stack_usage_percent=round(100 * usage / limit, 2),
                          stack_budget_exceeded=usage > limit)
            if usage > limit:
                errors.append(f"{name}: stack estimate {usage} exceeds limit {limit}")
        if not complete:
            LOGGER.warning("%s: stack analysis contains known gaps", name)
        metrics.update({f"{name}.{key}": value for key, value in values.items()})
    return metrics, errors
