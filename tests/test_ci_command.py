"""Tests for optional cikit command registration."""

import argparse
import json
from pathlib import Path
from unittest.mock import Mock
from importlib.metadata import entry_points

import pytest

from puncover.ci_commands import puncover


def test_register():
    parser = argparse.ArgumentParser()
    puncover.register(parser.add_subparsers(dest="command", required=True), "puncover")
    args = parser.parse_args(["puncover", "--elf", "app.elf", "--build-dir", "build",
                              "--function", "boot_go:::16384"])
    assert args.elf == Path("app.elf")
    assert args.function == ["boot_go:::16384"]
    assert args.func is puncover.command


def test_installed_entry_point():
    points = entry_points(group="cikit.commands", name="puncover")
    assert any(point.value == "puncover.ci_commands" for point in points)


def test_cikit_discovery():
    loader = pytest.importorskip("cikit.ci.loader")
    assert loader.iter_command_modules()["puncover"] == "puncover.ci_commands.puncover"


def test_generate(tmp_path, monkeypatch):
    artifacts = pytest.importorskip("cikit.artifacts")
    from puncover import puncover as core

    elf = tmp_path / "app.elf"
    elf.touch()
    builder = Mock()
    collector = builder.collector
    collector.report_max_static_stack_usages_from_function_names.return_value = {
        "boot_go": {"max_static_stack_size": 13920}
    }
    create = Mock(return_value=builder)
    monkeypatch.setattr(core, "create_builder", create)
    env = Mock()
    env.resolve_path.side_effect = lambda path: tmp_path / path
    exported = {}

    def copy_artifact(path, artifact_type):
        assert artifact_type == artifacts.ArtifactType.METADATA
        assert path.name == "puncover.json"
        exported.update(json.loads(path.read_text(encoding="utf-8")))
        return "artifact"

    env.copy_artifact.side_effect = copy_artifact
    args = argparse.Namespace(elf=Path("app.elf"), build_dir=Path("."), src_root=Path("."),
                              gcc_tools_base="arm-none-eabi-", verbose_stack_usage=False,
                              function=["boot_go:::16384"])
    assert puncover.generate(env, args) == "artifact"
    builder.build_if_needed.assert_called_once_with()
    collector.report_max_static_stack_usages_from_function_names.assert_called_once_with(
        args.function, "json"
    )
    assert exported["no_tag"]["stack_report"]["boot_go"]["max_static_stack_size"] == 13920
    collector.prepare_report_for_json_export.assert_called_once()


def test_missing_elf(tmp_path):
    errors = pytest.importorskip("cikit.errors")
    env = Mock()
    env.resolve_path.side_effect = lambda path: tmp_path / path
    args = argparse.Namespace(elf=Path("missing.elf"), build_dir=Path("."), src_root=Path("."))
    with pytest.raises(errors.CiToolsError, match="ELF file not found"):
        puncover.generate(env, args)
    env.copy_artifact.assert_not_called()
