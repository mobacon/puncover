"""Regression tests for the optional Puncover overview command.

Author:
    Sven Schlender
Date:
    2026-12-21
"""

import argparse
import csv
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from puncover.ci_commands import _report as report_renderer, puncover_overview
from puncover.ci_commands._metrics import evaluate

try:
    from cikit.artifacts import Artifact, ArtifactRegistry, ArtifactType
    from cikit.errors import CiToolsError
except ImportError:
    HAS_CIKIT = False
else:
    HAS_CIKIT = True


class FakeEnv:
    """Minimal local artifact registry for simulated analysis runs."""

    def __init__(self, root):
        self.name = "puncover_overview"
        self.root = root / "public"
        self.root.mkdir()
        self.registry = ArtifactRegistry(root / "registry", self.root)

    def add(self, run, name, content, artifact_type):
        path = self.root / run / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        artifact = Artifact(path, name, artifact_type, run)
        return self.registry.add(artifact)

    def get_artifacts(self, run=None, artifact_type=None):
        return self.registry.get(run=run, artifact_type=artifact_type)

    def copy_artifact(self, path, artifact_type):
        target = self.root / self.name / path.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        artifact = Artifact(target, target.name, artifact_type, self.name)
        return self.registry.add(artifact)


def _report(name, usage, limit=None, missing=False):
    """Build a compact representative JSON report for one requested function."""
    entry = {"max_static_stack_size": usage, "call_stack": []}
    if limit is not None:
        entry["max_stack_size"] = limit
    symbols = [{"address": 1, "name": name, "stack_size": usage}]
    if missing:
        symbols[0]["callees"] = [{"from": 1, "to": 2}]
        symbols.append({"address": 2, "name": "unknown_stack"})
    return json.dumps({"no_tag": {"functions": symbols, "stack_report": {name: entry}}})


class TestOverviewRegistration(unittest.TestCase):
    def test_cli_options(self):
        parser = argparse.ArgumentParser()
        puncover_overview.register(parser.add_subparsers(), "puncover_overview")
        args = parser.parse_args([
            "puncover_overview", "--run", "e7a-lto-on", "--run", "e7a-lto-off",
            "--function", "main", "--report-title", "Crypto comparison",
        ])
        self.assertEqual(args.run, ["e7a-lto-on", "e7a-lto-off"])
        self.assertEqual(args.function, ["main"])
        self.assertEqual(args.report_title, "Crypto comparison")
        self.assertIs(args.func, puncover_overview.command)


class TestReportStatus(unittest.TestCase):
    def test_analysis_and_budget_are_independent(self):
        for complete in (True, False):
            for exceeded in (True, False):
                with self.subTest(complete=complete, exceeded=exceeded):
                    rows = dict(report_renderer._evaluation_rows({
                        "stack_analysis_complete": complete,
                        "stack_budget_exceeded": exceeded,
                        "stack_usage_bytes": 100,
                        "stack_limit_bytes": 80 if exceeded else 120,
                        "stack_missing_sizes": 0 if complete else 1,
                        "stack_cycle_detected": False,
                    }))
                    self.assertEqual(rows["Analysis"], "Complete" if complete else "Incomplete")
                    self.assertEqual(rows["Budget"], "Exceeded" if exceeded else "Within estimate")
                    self.assertEqual(rows["Missing stack sizes"], "0" if complete else "1")
                    self.assertEqual(rows["Call graph cycle"], "No")

    def test_unavailable_values_are_not_zero(self):
        unavailable = dict(report_renderer._evaluation_rows({}))
        self.assertEqual(unavailable["Analysis"], "Unavailable")
        self.assertEqual(unavailable["Budget"], "Unavailable")
        self.assertEqual(unavailable["Call graph cycle"], "n/a")
        self.assertEqual(unavailable["Missing stack sizes"], "n/a")
        no_limit = dict(report_renderer._evaluation_rows({
            "stack_analysis_complete": True, "stack_usage_bytes": 0,
        }))
        self.assertEqual(no_limit["Budget"], "Not set")
        self.assertEqual(no_limit["Stack estimate [B]"], "0")
        self.assertEqual(no_limit["Stack limit [B]"], "n/a")


@unittest.skipUnless(HAS_CIKIT, "cikit extra not installed")
class TestPuncoverOverview(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = FakeEnv(Path(self.temp.name))

    def test_aggregate_runs_and_register_all_exports(self):
        self.env.add("lto-on", "puncover.json", _report("main", 14184, 16384, missing=True),
                     ArtifactType.METADATA)
        self.env.add("lto-on", "report.rst", "Individual report", ArtifactType.RST)
        self.env.add("lto-off", "puncover.json", _report("main", 13920), ArtifactType.METADATA)
        self.env.add("other", "unrelated.json", "{}", ArtifactType.METADATA)
        args = argparse.Namespace(run=[], function=[], report_title="Crypto comparison")
        rst = puncover_overview.generate(self.env, args)
        exports = {item.target_name: item for item in self.env.get_artifacts(run=self.env.name)}
        self.assertEqual(set(exports), {"overview.rst", "puncover_overview.csv",
                                        "puncover_overview.json"})
        result = json.loads(exports["puncover_overview.json"].path.read_text(encoding="utf-8"))
        self.assertEqual(result["schema_version"], 1)
        off, on = result["rows"]
        self.assertEqual(off["run"], "lto-off")
        self.assertIsNone(off["stack_limit_bytes"])
        self.assertTrue(off["stack_analysis_complete"])
        self.assertEqual(on["stack_usage_bytes"], 14184)
        self.assertEqual(on["stack_reserve_bytes"], 2200)
        self.assertEqual(on["stack_usage_percent"], 86.57)
        self.assertFalse(on["stack_analysis_complete"])
        self.assertEqual(on["stack_missing_sizes"], 1)
        with exports["puncover_overview.csv"].path.open(encoding="utf-8", newline="") as stream:
            csv_rows = list(csv.DictReader(stream))
        self.assertEqual(csv_rows[0]["stack_limit_bytes"], "")
        self.assertEqual(csv_rows[1]["stack_usage_bytes"], "14184")
        rendered = rst.path.read_text(encoding="utf-8")
        for value in ("Crypto comparison", "**Incomplete**", "n/a", "14184",
                      ":doc:`lto-on", ":download:`lto-off", "puncover_overview.csv",
                      "     - Within estimate", "     - Not set",
                      "Interpreting the results", "not a safety guarantee",
                      "They are not verified safety margins."):
            self.assertIn(value, rendered)
        # Repeated generation must not treat overview JSON as an input report.
        self.assertEqual(len(puncover_overview.collect(self.env)[0]), 2)
        self.assertIn("     - Limit [B]", rendered)
        self.assertNotIn("**Stack budget:", rendered)
        self.assertNotIn("     - Estimated reserve [B]", rendered)
        self.assertNotIn("     - Diagnostics", rendered)
        self.assertNotIn("     - JSON", rendered)
        self.assertEqual(csv_rows[1]["stack_reserve_bytes"], "2200")
        self.assertEqual(csv_rows[1]["stack_missing_sizes"], "1")

    def test_compact_overview_with_shared_stack_limit(self):
        for run, usage in (("lto-on", 14184), ("lto-off", 13920)):
            self.env.add(run, "puncover.json", _report("main", usage, 102400, missing=True),
                         ArtifactType.METADATA)
        self.env.add("lto-on", "report.rst", "Individual report", ArtifactType.RST)
        args = argparse.Namespace(run=[], function=["main"], report_title=None)
        rendered = puncover_overview.generate(self.env, args).path.read_text(encoding="utf-8")
        self.assertIn("**Stack budget: 100 KiB (102400 B)**", rendered)
        self.assertIn("   * - Run\n     - Stack [B]\n     - Usage [%]\n"
                      "     - Budget\n     - Analysis", rendered)
        self.assertNotIn("     - Limit [B]", rendered)
        self.assertNotIn("     - Diagnostics", rendered)
        self.assertIn(":doc:`lto-on", rendered)
        self.assertIn(":download:`lto-off", rendered)
        self.assertIn("     - 13.85", rendered)
        self.assertIn("     - **Incomplete**", rendered)
        self.assertIn("Interpreting the results", rendered)

    def test_distinct_limits_remain_visible_per_run(self):
        self.env.add("a", "puncover.json", _report("main", 20, 100), ArtifactType.METADATA)
        self.env.add("b", "puncover.json", _report("main", 30, 200), ArtifactType.METADATA)
        args = argparse.Namespace(run=[], function=["main"], report_title=None)
        rendered = puncover_overview.generate(self.env, args).path.read_text(encoding="utf-8")
        self.assertNotIn("**Stack budget:", rendered)
        self.assertIn("     - Limit [B]", rendered)
        self.assertIn("     - 20\n     - 100\n     - 20.0", rendered)
        self.assertIn("     - 30\n     - 200\n     - 15.0", rendered)

    def test_common_limit_is_per_function_and_requires_all_runs(self):
        for limits, expected in (([100, 100], 100), ([100, 200], None),
                                 ([100, None], None), ([None, None], None), ([], None)):
            rows = [{"stack_limit_bytes": limit} for limit in limits]
            self.assertEqual(puncover_overview._common_limit(rows), expected)
        for run, usage in (("a", 20), ("b", 30)):
            report = json.loads(_report("main", usage, 100))
            other = json.loads(_report("boot_go", usage + 1, 200))["no_tag"]
            other["functions"][0]["address"] = 2
            report["no_tag"]["functions"].extend(other["functions"])
            report["no_tag"]["stack_report"].update(other["stack_report"])
            self.env.add(run, "puncover.json", json.dumps(report), ArtifactType.METADATA)
        args = argparse.Namespace(run=[], function=[], report_title=None)
        rendered = puncover_overview.generate(self.env, args).path.read_text(encoding="utf-8")
        self.assertIn("**Stack budget: 100 B**", rendered)
        self.assertIn("**Stack budget: 200 B**", rendered)
        self.assertNotIn("     - Limit [B]", rendered)

    def test_individual_report_explains_statuses_and_diagnostics(self):
        self.env.name = "individual"
        raw = _report("main", 100, limit=120, missing=True)
        report = json.loads(raw)["no_tag"]
        artifact = self.env.add(self.env.name, "puncover.json", raw, ArtifactType.METADATA)
        args = argparse.Namespace(report_title="Individual report", elf="app.elf",
                                  build_dir="build", src_root=".", gcc_tools_base=None,
                                  timeline_limit=0)
        metrics, errors = evaluate(report, ["main:::120"])
        rst = report_renderer.write_rst(self.env, artifact, report, metrics, errors, args)
        rendered = rst.path.read_text(encoding="utf-8")
        for value in ("   * - Budget", "     - Within estimate",
                      "   * - Analysis", "     - Incomplete",
                      "   * - Missing stack sizes", "   * - Functions with unresolved calls",
                      "Interpreting the results", "not a safety guarantee",
                      "This does not prove a worst-case stack bound."):
            self.assertIn(value, rendered)
        self.assertFalse(errors)

    def test_overview_explains_exceeded_and_unavailable(self):
        self.env.add("over", "puncover.json", _report("main", 100, limit=80, missing=True),
                     ArtifactType.METADATA)
        self.env.add("other", "puncover.json", _report("other", 12), ArtifactType.METADATA)
        args = argparse.Namespace(run=[], function=["main"], report_title=None)
        rst = puncover_overview.generate(self.env, args)
        rendered = rst.path.read_text(encoding="utf-8")
        self.assertIn("     - **Exceeded**", rendered)
        self.assertIn("     - **Incomplete**", rendered)
        self.assertIn("     - Unavailable", rendered)
        self.assertIn("     - n/a", rendered)

    def test_selection_missing_function_and_zero(self):
        self.env.add("a", "puncover.json", _report("main", 0), ArtifactType.METADATA)
        self.env.add("b", "puncover.json", _report("boot_go", 32), ArtifactType.METADATA)
        self.env.add("c", "puncover.json", _report("main", 77), ArtifactType.METADATA)
        rows, _ = puncover_overview.collect(self.env, ["a", "b"], ["main"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["stack_usage_bytes"], 0)
        self.assertIsNone(rows[1]["stack_usage_bytes"])
        self.assertIsNone(rows[1]["stack_analysis_complete"])
        with self.assertRaisesRegex(CiToolsError, "No stack report for function"):
            puncover_overview.collect(self.env, ["a", "b"], ["typo"])

    def test_budget_violation_is_retained(self):
        self.env.add("over", "puncover.json", _report("main", 100, limit=80),
                     ArtifactType.METADATA)
        rows, _ = puncover_overview.collect(self.env)
        self.assertTrue(rows[0]["stack_budget_exceeded"])
        self.assertEqual(rows[0]["stack_reserve_bytes"], -20)

    def test_missing_and_conflicting_runs(self):
        with self.assertRaises(CiToolsError):
            puncover_overview.collect(self.env)
        self.env.add("a", "puncover.json", _report("main", 32), ArtifactType.METADATA)
        with self.assertRaises(CiToolsError):
            puncover_overview.collect(self.env, ["absent"])
        self.env.name = "a"
        with self.assertRaises(CiToolsError):
            puncover_overview.collect(self.env)

    def test_invalid_report_is_not_silently_ignored(self):
        self.env.add("a", "puncover.json", "{}", ArtifactType.METADATA)
        with self.assertRaisesRegex(CiToolsError, "run 'a'"):
            puncover_overview.collect(self.env)

    def test_duplicate_report_is_rejected(self):
        artifact = self.env.add("a", "puncover.json", _report("main", 1), ArtifactType.METADATA)
        duplicate = artifact.path.with_name("duplicate.json")
        shutil.copyfile(artifact.path, duplicate)
        self.env.registry.add(Artifact(duplicate, artifact.target_name,
                                       artifact.artifact_type, artifact.run))
        with self.assertRaisesRegex(CiToolsError, "Multiple Puncover"):
            puncover_overview.collect(self.env)
