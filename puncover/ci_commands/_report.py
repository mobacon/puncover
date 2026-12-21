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
        document.add_block(_table(_escape(name), ["Metric", "Value"], [
            (key.removeprefix("stack_").replace("_", " "), value)
            for key, value in sorted(values.items())
        ] or [("Evaluation", "Unavailable")]))
        frames = entry.get("call_stack", [])
        if frames:
            document.add_block(_table("Critical call path", ["Function", "Stack (bytes)"], [
                (frame["function"], frame.get("stack_size", "???")) for frame in frames
            ]))
    if args.timeline_limit != 0:
        document.add_block(timeline_artifacts_block(env.get_run_artifacts(ArtifactType.TIMELINE)))
    document.add_block(artifact_links_block([artifact], title="JSON report"))
    with TemporaryDirectory(prefix="cikit-puncover-report-") as directory:
        path = Path(directory) / "report.rst"
        path.write_text(document.text(), encoding="utf-8")
        return env.copy_artifact(path, ArtifactType.RST)
