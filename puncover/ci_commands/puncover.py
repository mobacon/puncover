"""Register the optional Puncover CI command."""


def command(args):
    """Reject analysis requests until the integration is implemented."""
    from cikit.errors import CiToolsError

    raise CiToolsError("Puncover CI analysis is not implemented yet.")


def register(subparsers, name):
    """Register the command with cikit's argument parser."""
    parser = subparsers.add_parser(name, help="Analyze ELF and stack usage.")
    parser.set_defaults(func=command)
