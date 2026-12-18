"""Tests for optional cikit command registration."""

import argparse
from importlib.metadata import entry_points

import pytest

from puncover.ci_commands import puncover


def test_register():
    parser = argparse.ArgumentParser()
    puncover.register(parser.add_subparsers(dest="command", required=True), "puncover")
    args = parser.parse_args(["puncover"])
    assert args.func is puncover.command


def test_installed_entry_point():
    points = entry_points(group="cikit.commands", name="puncover")
    assert any(point.value == "puncover.ci_commands" for point in points)


def test_cikit_discovery():
    loader = pytest.importorskip("cikit.ci.loader")
    assert loader.iter_command_modules()["puncover"] == "puncover.ci_commands.puncover"


def test_unimplemented_command():
    errors = pytest.importorskip("cikit.errors")
    with pytest.raises(errors.CiToolsError, match="not implemented"):
        puncover.command(argparse.Namespace())
