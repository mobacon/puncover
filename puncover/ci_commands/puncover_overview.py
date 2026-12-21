"""Aggregate existing Puncover reports from registered cikit runs.

The overview uses the local artifact registry and recomputes diagnostics from the
JSON reports, without running ELF analysis or querying historical remote data.

Author:
    Sven Schlender
Date:
    2026-12-21
"""

import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from puncover.ci_commands._metrics import evaluate
from puncover.ci_commands._report import (
    _analysis_status, _budget_status, _escape, _interpretation_block, _value,
)
from puncover.ci_commands.puncover import REPORT_FILENAME


METRIC_KEYS = (
    "stack_usage_bytes",
    "stack_limit_bytes",
    "stack_reserve_bytes",
    "stack_usage_percent",
    "stack_budget_exceeded",
    "stack_analysis_complete",
    "stack_missing_sizes",
    "stack_unresolved_calls",
    "stack_unbounded_sizes",
    "stack_cycle_detected",
)
COLUMNS = ("run", "function", *METRIC_KEYS)


def _load_report(artifact):
    """Read and validate the basic structure of a registered Puncover report."""
    from cikit.errors import CiToolsError

    try:
        report = json.loads(artifact.path.read_text(encoding="utf-8"))["no_tag"]
        if not isinstance(report["functions"], list):
            raise ValueError("functions must be a list")
        if not isinstance(report.get("stack_report", {}), dict):
            raise ValueError("stack_report must be an object")
        return report
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CiToolsError(f"Invalid Puncover report for run '{artifact.run}': {exc}") from exc


def _rows(run, report, functions):
    """Evaluate the requested functions using the original per-run budgets."""
    from cikit.errors import CiToolsError

    entries = report.get("stack_report", {})
    requests = []
    try:
        for name in functions:
            if name not in entries:
                continue
            entry = entries[name]
            usage = entry["max_static_stack_size"]
            if not isinstance(usage, int) or isinstance(usage, bool) or usage < 0:
                raise ValueError(f"Invalid stack estimate for {name}")
            limit = entry.get("max_stack_size")
            if limit is not None and (
                not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0
            ):
                raise ValueError(f"Invalid stack limit for {name}")
            requests.append(name if limit is None else f"{name}:::{limit}")
        # Budget failures belong to the analysis run, not the overview command.
        # The metrics retain the exceeded-budget flag and all known gaps.
        metrics, _ = evaluate(report, requests)
    except (ValueError, KeyError, TypeError) as exc:
        raise CiToolsError(f"Invalid stack report for run '{run}': {exc}") from exc

    rows = []
    for name in functions:
        row = {"run": run, "function": name}
        row.update({key: metrics.get(f"{name}.{key}") for key in METRIC_KEYS})
        rows.append(row)
    return rows


def collect(env, selected_runs=(), selected_functions=()):
    """Collect registered reports across runs, preserving explicit missing values."""
    from cikit.artifacts import ArtifactType
    from cikit.errors import CiToolsError

    artifacts = {}
    selected = set(selected_runs)
    for artifact in env.get_artifacts(artifact_type=ArtifactType.METADATA):
        if artifact.target_name != REPORT_FILENAME:
            continue
        if artifact.run == env.name:
            raise CiToolsError("Puncover overview requires a separate logical run name.")
        if selected and artifact.run not in selected:
            continue
        if artifact.run in artifacts:
            raise CiToolsError(f"Multiple Puncover reports registered for run '{artifact.run}'")
        artifacts[artifact.run] = artifact

    missing_runs = selected - artifacts.keys()
    if missing_runs:
        raise CiToolsError(f"No Puncover report for run(s): {', '.join(sorted(missing_runs))}")
    if not artifacts:
        raise CiToolsError("No registered Puncover reports available.")
    reports = {run: _load_report(artifact) for run, artifact in sorted(artifacts.items())}
    available = {name for report in reports.values() for name in report.get("stack_report", {})}
    functions = list(dict.fromkeys(selected_functions)) if selected_functions else sorted(available)
    if not functions:
        raise CiToolsError("No function stack reports available; run puncover with --function.")
    missing_functions = set(functions) - available
    if missing_functions:
        raise CiToolsError(
            f"No stack report for function(s): {', '.join(sorted(missing_functions))}"
        )

    rows = [row for run, report in reports.items() for row in _rows(run, report, functions)]
    return rows, artifacts


def _common_limit(rows):
    """Return a shared configured limit only when every run has that limit."""
    limits = {row["stack_limit_bytes"] for row in rows}
    return next(iter(limits)) if len(limits) == 1 and None not in limits else None


def _write_rst(env, path, rows, reports, exports, title):
    """Render a per-function comparison, linking to original reports and exports."""
    from cikit.artifacts import ArtifactType
    from cikit.rst_tools import RstBlock, RstDocument, artifact_links_block, get_sphinx_paths

    individual = {
        item.run: item
        for item in env.get_artifacts(artifact_type=ArtifactType.RST)
        if item.run in reports and item.target_name == "report.rst"
    }
    paths = get_sphinx_paths()
    document = RstDocument(title or "Puncover Overview")
    document.append("Static stack estimates are not proven upper bounds.")
    document.append(
        "Incomplete analyses contain known gaps. Unavailable values are shown as n/a, not zero."
    )
    document.append("")
    document.append("Run names link to individual reports or, if unavailable, original JSON reports.")
    document.append("Detailed metrics and diagnostics are included in the CSV and JSON exports.")
    for function in dict.fromkeys(row["function"] for row in rows):
        function_rows = [row for row in rows if row["function"] == function]
        common_limit = _common_limit(function_rows)
        block = RstBlock(_escape(function))
        headers = ["Run", "Stack [B]"]
        if common_limit is None:
            headers.append("Limit [B]")
        else:
            budget_text = f"{common_limit} B"
            if common_limit % 1024 == 0:
                budget_text = f"{common_limit // 1024} KiB ({budget_text})"
            block.extend([f"**Stack budget: {budget_text}**", ""])
        headers.extend(["Usage [%]", "Budget", "Analysis"])
        block.extend([".. list-table::", "   :header-rows: 1", ""])
        block.extend(["   * - " + headers[0], *["     - " + header for header in headers[1:]]])
        for row in function_rows:
            run = row["run"]
            label = _escape(run)
            if run in individual:
                report_path = paths.report_path(individual[run]).with_suffix("").as_posix()
                label = f":doc:`{label} </{report_path}>`"
            else:
                label = f":download:`{label} <{paths.rst_artifact(reports[run])}>`"
            complete = row["stack_analysis_complete"]
            analysis = _analysis_status(complete)
            if complete is False:
                analysis = f"**{analysis}**"
            budget = _budget_status(row["stack_budget_exceeded"], complete)
            if budget == "Exceeded":
                budget = f"**{budget}**"
            values = [_value(row["stack_usage_bytes"])]
            if common_limit is None:
                values.append(_value(row["stack_limit_bytes"]))
            values.extend([_value(row["stack_usage_percent"]), budget, analysis])
            block.extend(["   * - " + label, *["     - " + value for value in values]])
        document.add_block(block)

    if individual:
        toctree = RstBlock()
        toctree.extend([".. toctree::", "   :maxdepth: 1", "   :hidden:", ""])
        toctree.extend(
            [
                f"   /{paths.report_path(artifact).with_suffix('').as_posix()}"
                for _, artifact in sorted(individual.items())
            ]
        )
        document.add_block(toctree)
    document.add_block(_interpretation_block())
    document.add_block(artifact_links_block(exports, title="Overview exports"))
    path.write_text(document.text(), encoding="utf-8")


def generate(env, args):
    """Register compact CSV, JSON, and RST comparisons without rerunning Puncover."""
    from cikit.artifacts import ArtifactType

    rows, reports = collect(env, args.run, args.function)
    with TemporaryDirectory(prefix="cikit-puncover-overview-") as directory:
        root = Path(directory)
        csv_path = root / "puncover_overview.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)

        json_path = root / "puncover_overview.json"
        json_path.write_text(
            json.dumps({"schema_version": 1, "rows": rows}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        exports = [
            env.copy_artifact(csv_path, ArtifactType.METADATA),
            env.copy_artifact(json_path, ArtifactType.METADATA),
        ]
        rst_path = root / "overview.rst"
        _write_rst(env, rst_path, rows, reports, exports, args.report_title)
        return env.copy_artifact(rst_path, ArtifactType.RST)


def run(env, status, args):
    """Execute the overview within the common cikit CI section."""
    from cikit import CiSection

    with CiSection("Generate Puncover overview", status=status):
        generate(env, args)


def command(args):
    """Execute the command through the common cikit runner."""
    from cikit.ci import run_ci_script

    return run_ci_script("puncover_overview", lambda env, status: run(env, status, args), args=args)


def register(subparsers, name):
    """Register the overview command with the lazy cikit command loader."""
    parser = subparsers.add_parser(name, help="Compare registered Puncover run reports.")
    parser.add_argument(
        "--run", action="append", default=[], help="Select a run alias (repeatable)."
    )
    parser.add_argument(
        "--function", action="append", default=[], help="Filter function names (repeatable)."
    )
    parser.add_argument("--report-title", help="RST report title (default: Puncover Overview).")
    parser.set_defaults(func=command)
