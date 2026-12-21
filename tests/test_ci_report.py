"""Tests for the optional cikit report integration."""

from argparse import Namespace
from pathlib import Path
from unittest.mock import Mock

import pytest

from puncover.ci_commands import _report, puncover


def test_timeline_limit():
    assert puncover._timeline_limit("0") == 0
    assert puncover._timeline_limit("20") == 20
    with pytest.raises(Exception, match="non-negative"):
        puncover._timeline_limit("-1")


@pytest.mark.parametrize("budget", [False, True])
def test_timelines(monkeypatch, budget):
    macros = pytest.importorskip("cikit.macros")
    chart = Mock()
    factory = Mock(return_value=chart)
    monkeypatch.setattr(macros, "chart_timeline", factory)
    env = Mock()
    metrics = {"boot.stack_usage_bytes": 100}
    if budget:
        metrics["boot.stack_usage_percent"] = 125
    _report.create_timelines(env, metrics, 20)
    factory.assert_called_once_with(env, keys=list(metrics),
                                    title="Stack Usage: boot", limit=20)
    chart.set_chart_options.assert_called_once_with(y_title="Stack usage [B]")
    if budget:
        chart.set_series_options.assert_called_once_with("boot.stack_usage_percent",
                                                         secondary=True)
        chart.set_min_y_range.assert_not_called()
    else:
        chart.set_series_options.assert_not_called()
        chart.set_min_y_range.assert_called_once_with(0, 1)
    chart.create.assert_called_once_with(env, "stack-usage")


def test_multiple_timelines(monkeypatch):
    macros = pytest.importorskip("cikit.macros")
    first, second = Mock(), Mock()
    factory = Mock(side_effect=[first, second])
    monkeypatch.setattr(macros, "chart_timeline", factory)
    env = Mock()
    metrics = {"boot.stack_usage_bytes": 100, "main.stack_usage_bytes": 120,
               "main.stack_usage_percent": 60}
    _report.create_timelines(env, metrics, None)
    assert factory.call_count == 2
    first.create.assert_called_once_with(env, "stack-usage")
    second.create.assert_called_once_with(env, "stack-usage-2")
    first.set_series_options.assert_not_called()
    second.set_series_options.assert_called_once_with("main.stack_usage_percent",
                                                      secondary=True)


def test_disabled_timelines(monkeypatch):
    macros = pytest.importorskip("cikit.macros")
    factory = Mock()
    monkeypatch.setattr(macros, "chart_timeline", factory)
    _report.create_timelines(Mock(), {"boot.stack_usage_bytes": 100}, 0)
    factory.assert_not_called()


def test_failed_budget_report():
    artifacts = pytest.importorskip("cikit.artifacts")
    env = Mock()
    artifact = Mock(run="test", target_name="puncover.json", size=100, hash=None,
                    artifact_type=artifacts.ArtifactType.METADATA)
    args = Namespace(report_title="Test report", elf=Path("app.elf"),
                     build_dir=Path("build"), src_root=Path("."),
                     gcc_tools_base=None, timeline_limit=0)

    def copy(path, kind):
        assert kind == artifacts.ArtifactType.RST
        text = path.read_text(encoding="utf-8")
        assert "Test report" in text
        assert "exceeds limit" in text
        assert "Critical call path" in text
        assert "puncover.json" in text
        assert "not proven upper bounds" in text
        return "report"

    env.copy_artifact.side_effect = copy
    report = {"stack_report": {"boot": {"call_stack": [
        {"function": "boot", "stack_size": 100}]}}}
    assert _report.write_rst(env, artifact, report, {"boot.stack_usage_bytes": 100},
                             ["boot exceeds limit"], args) == "report"
    env.get_run_artifacts.assert_not_called()
