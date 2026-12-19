"""Tests for stack metrics and conservative graph diagnostics."""

import pytest

from puncover.ci_commands._metrics import evaluate


def report():
    return {
        "stack_report": {"boot_go": {"max_static_stack_size": 13920}},
        "functions": [
            {"name": "boot_go", "address": 1, "stack_size": 16,
             "callees": [{"to": 2}]},
            {"name": "verify", "address": 2, "stack_size": 13904},
        ],
    }


def test_budget():
    metrics, errors = evaluate(report(), ["boot_go:::16384"])
    assert not errors
    assert metrics["boot_go.stack_reserve_bytes"] == 2464
    assert metrics["boot_go.stack_usage_percent"] == 84.96
    assert metrics["boot_go.stack_analysis_complete"] is True


def test_over_budget():
    metrics, errors = evaluate(report(), ["boot_go:::100"])
    assert errors
    assert metrics["boot_go.stack_budget_exceeded"] is True


def test_transitive_gaps():
    data = report()
    data["functions"][1]["callees"] = [{"to": 3}]
    data["functions"].append({"name": "leaf", "address": 3,
                              "performs_indirect_call": True,
                              "stack_qualifiers": "dynamic", "callees": [{"to": 1}]})
    metrics, errors = evaluate(data, ["boot_go"])
    assert not errors
    assert metrics["boot_go.stack_missing_sizes"] == 1
    assert metrics["boot_go.stack_unresolved_calls"] == 1
    assert metrics["boot_go.stack_unbounded_sizes"] == 1
    assert metrics["boot_go.stack_cycle_detected"] is True
    assert metrics["boot_go.stack_analysis_complete"] is False


@pytest.mark.parametrize("requests", [["unknown"], ["boot_go:::0"],
                                     ["boot_go:::abc"], ["boot_go", "boot_go"]])
def test_invalid_requests(requests):
    assert evaluate(report(), requests)[1]
