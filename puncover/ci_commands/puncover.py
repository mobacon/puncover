"""Run Puncover analysis and register its JSON report with cikit."""

import datetime
import json
from pathlib import Path
from tempfile import TemporaryDirectory


REPORT_FILENAME = "puncover.json"


def generate(env, args):
    """Analyze the selected ELF and register a fresh JSON report."""
    from cikit.artifacts import ArtifactType
    from cikit.errors import CiToolsError

    from puncover.puncover import create_builder, get_arm_tools_prefix_path

    elf = env.resolve_path(args.elf)
    build_dir = env.resolve_path(args.build_dir)
    src_root = env.resolve_path(args.src_root)
    if not elf.is_file():
        raise CiToolsError(f"ELF file not found: {elf}")
    if not build_dir.is_dir():
        raise CiToolsError(f"Build directory not found: {build_dir}")
    if not src_root.is_dir():
        raise CiToolsError(f"Source directory not found: {src_root}")
    gcc_base = args.gcc_tools_base or get_arm_tools_prefix_path()
    if not gcc_base:
        raise CiToolsError("GCC tools not found; specify --gcc-tools-base.")

    try:
        builder = create_builder(
            gcc_base,
            elf_file=str(elf),
            su_dir=str(build_dir),
            src_root=str(src_root),
            verbose_stack_usage=args.verbose_stack_usage,
        )
        builder.build_if_needed()
        collector = builder.collector
        data = {"timestamp": datetime.datetime.now().isoformat()}
        if args.function:
            data["stack_report"] = collector.report_max_static_stack_usages_from_function_names(
                args.function, "json"
            )
        collector.prepare_report_for_json_export(data)
        with TemporaryDirectory(prefix="cikit-puncover-") as temp_dir:
            report = Path(temp_dir) / REPORT_FILENAME
            report.write_text(
                json.dumps({"no_tag": data}, indent=4, ensure_ascii=False), encoding="utf-8"
            )
            return env.copy_artifact(report, ArtifactType.METADATA)
    except Exception as exc:
        raise CiToolsError(f"Puncover analysis failed: {exc}") from exc


def run(env, status, args):
    """Execute the analysis in a cikit section."""
    from cikit import CiSection
    from cikit.errors import CiToolsError

    from puncover.ci_commands._metrics import evaluate

    with CiSection("Analyze ELF and stack usage", status=status):
        artifact = generate(env, args)

    with CiSection("Evaluate stack usage", status=status):
        report = json.loads(artifact.path.read_text(encoding="utf-8"))["no_tag"]
        metrics, errors = evaluate(report, args.function)
        env.data_update(metrics)
        if errors:
            raise CiToolsError("; ".join(errors))


def command(args):
    """Execute the command through the cikit runner."""
    from cikit.ci import run_ci_script

    return run_ci_script("puncover", lambda env, status: run(env, status, args), args=args)


def register(subparsers, name):
    """Register the command with cikit's argument parser."""
    parser = subparsers.add_parser(name, help="Analyze ELF and stack usage.")
    parser.add_argument("--elf", required=True, type=Path, help="ELF file.")
    parser.add_argument("--build-dir", required=True, type=Path, help="Build directory.")
    parser.add_argument("--src-root", type=Path, default=Path("."), help="Source root.")
    parser.add_argument("--gcc-tools-base", help="GCC tool filename prefix.")
    parser.add_argument(
        "--function", action="append", default=[], help="Function or function:::stack_limit."
    )
    parser.add_argument("--verbose-stack-usage", action="store_true")
    parser.add_argument("--report-title", help="Title for the future RST report.")
    parser.set_defaults(func=command)
