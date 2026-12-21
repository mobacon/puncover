"""Render cikit reports from existing Puncover results."""

from pathlib import Path
from tempfile import TemporaryDirectory


def _escape(value):
    """Escape inline RST markup in externally supplied text."""
    text = str(value).replace("\n", " ").replace("\r", " ")
    for char in ("\\", "`", "*", "_", "|", "<", ">"):
        text = text.replace(char, "\\" + char)
    return text


def _table(title, headers, rows):
    from cikit.rst_tools import RstBlock

    block = RstBlock(title)
    block.extend([".. list-table::", "   :header-rows: 1", ""])
    for row in [headers, *rows]:
        block.extend(["   * - " + _escape(row[0]),
                      *["     - " + _escape(value) for value in row[1:]]])
    return block


def _analysis_status(complete):
    """Describe known call-graph coverage independently of the stack budget."""
    if complete is None:
        return "Unavailable"
    return "Complete" if complete else "Incomplete"


def _budget_status(exceeded, complete):
    """Describe the estimate comparison without claiming stack safety."""
    if complete is None:
        return "Unavailable"
    if exceeded is None:
        return "Not set"
    return "Exceeded" if exceeded else "Within estimate"


def _value(value):
    """Distinguish unavailable data from zero and false."""
    return "n/a" if value is None else str(value)


def _cycle_status(cycle):
    """Format the cycle indicator without interpreting missing data as false."""
    return "n/a" if cycle is None else ("Yes" if cycle else "No")


def _evaluation_rows(values):
    """Format stack metrics and independent status labels for a function."""
    metric_labels = (
        ("stack_usage_bytes", "Stack estimate [B]"),
        ("stack_limit_bytes", "Stack limit [B]"),
        ("stack_reserve_bytes", "Estimated reserve [B]"),
        ("stack_usage_percent", "Estimated utilization [%]"),
        ("stack_missing_sizes", "Missing stack sizes"),
        ("stack_unresolved_calls", "Functions with unresolved calls"),
        ("stack_unbounded_sizes", "Unbounded stack sizes"),
    )
    complete = values.get("stack_analysis_complete")
    return [
        ("Budget", _budget_status(values.get("stack_budget_exceeded"), complete)),
        ("Analysis", _analysis_status(complete)),
        *[(label, _value(values.get(key))) for key, label in metric_labels],
        ("Call graph cycle", _cycle_status(values.get("stack_cycle_detected"))),
    ]


def _interpretation_block():
    """Explain how to read stack estimates, diagnostics and budget comparisons."""
    from cikit.rst_tools import RstBlock

    block = RstBlock("Interpreting the results")
    block.extend([
        "Static stack estimates are not proven upper bounds.",
        "The budget comparison and the completeness of the analysis are independent.",
        "",
        "**Analysis**",
        "",
        "- Complete: No known gaps were detected in the analyzed call graph.",
        "  This does not prove a worst-case stack bound.",
        "- Incomplete: One or more known analysis gaps remain.",
        "  The reported stack estimate may underestimate the actual stack requirement.",
        "- Unavailable: No evaluable function report is available.",
        "",
        "**Budget**",
        "",
        "- Within estimate: The calculated stack estimate does not exceed the specified limit.",
        "  This is not a safety guarantee, especially if the analysis is incomplete.",
        "- Exceeded: The calculated estimate exceeds the specified limit.",
        "- Not set: No stack limit was specified.",
        "- Unavailable: No evaluable function report is available.",
        "",
        "Reserve and utilization are calculated from the estimate and the specified limit.",
        "They are not verified safety margins.",
        "Unavailable values are shown as n/a, not zero.",
        "",
        "**Known analysis gaps**",
        "",
        "- Missing stack sizes: Symbols without usable stack data, or missing symbols",
        "  referenced by the analyzed call graph.",
        "- Unresolved calls: Functions with indirect or otherwise unresolved calls.",
        "- Unbounded stack sizes: Functions with dynamic stack usage and no known bound.",
        "- Call graph cycle: A cycle was detected in the analyzed caller or callee graph.",
    ])
    return block


def create_timelines(env, metrics, limit):
    """Create one chart per function with optional secondary percentage axis."""
    from cikit.macros import chart_timeline

    if limit == 0:
        return
    suffix = ".stack_usage_bytes"
    for index, usage_key in enumerate(sorted(key for key in metrics if key.endswith(suffix))):
        name = usage_key.removesuffix(suffix)
        percent_key = f"{name}.stack_usage_percent"
        keys = [usage_key]
        if percent_key in metrics:
            keys.append(percent_key)
        chart = chart_timeline(env, keys=keys, title=f"Stack Usage: {name}", limit=limit)
        chart.set_chart_options(y_title="Stack usage [B]")
        if percent_key in metrics:
            chart.set_series_options(percent_key, secondary=True)
        else:
            chart.set_min_y_range(0, 1)
        filename = "stack-usage" if index == 0 else f"stack-usage-{index + 1}"
        chart.create(env, filename)


def write_rst(env, artifact, report, metrics, errors, args):
    """Register an RST report even when a stack budget has been exceeded."""
    from cikit.artifacts import ArtifactType
    from cikit.rst_tools import (
        RstDocument, artifact_links_block, timeline_artifacts_block,
    )

    document = RstDocument(args.report_title or "Puncover Report")
    document.append("Static stack estimates are not proven upper bounds.")
    document.add_block(_table("Analysis", ["Property", "Value"], [
        ("ELF", args.elf), ("Build directory", args.build_dir),
        ("Source root", args.src_root),
        ("GCC tool prefix", args.gcc_tools_base or "Automatic discovery"),
        ("Result", "Failed" if errors else "No budget or request errors"),
        ("Function symbols", len(report.get("functions", []))),
        ("Variable symbols", len(report.get("variables", []))),
    ]))
    if errors:
        document.add_block(_table("Errors", ["Message"], [(error,) for error in errors]))
    for name, entry in sorted(report.get("stack_report", {}).items()):
        prefix = name + "."
        values = {key[len(prefix):]: value for key, value in metrics.items()
                  if key.startswith(prefix) and key[len(prefix):].startswith("stack_")}
        document.add_block(_table(_escape(name), ["Metric", "Value"],
                                  _evaluation_rows(values)))
        frames = entry.get("call_stack", [])
        if frames:
            document.add_block(_table("Critical call path", ["Function", "Stack (bytes)"], [
                (frame["function"], frame.get("stack_size", "???")) for frame in frames
            ]))
    document.add_block(_interpretation_block())
    if args.timeline_limit != 0:
        document.add_block(timeline_artifacts_block(env.get_run_artifacts(ArtifactType.TIMELINE)))
    document.add_block(artifact_links_block([artifact], title="JSON report"))
    with TemporaryDirectory(prefix="cikit-puncover-report-") as directory:
        path = Path(directory) / "report.rst"
        path.write_text(document.text(), encoding="utf-8")
        return env.copy_artifact(path, ArtifactType.RST)
