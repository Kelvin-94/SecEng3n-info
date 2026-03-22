"""
CLI Interface — SecEng3N-info
Handles argument parsing, input validation, and pipeline entry.
"""

import argparse
import re
import ipaddress
import sys

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()

DOMAIN_REGEX = re.compile(
    r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

PRIVATE_IP_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]


def print_banner():
    banner = Text()
    banner.append("SecEng3N-info", style="bold cyan")
    banner.append("  |  Passive OSINT Intelligence Engine v1.0\n", style="white")
    banner.append("[SAFE MODE] ", style="bold green")
    banner.append("Passive collection only — no active scanning\n", style="green")
    banner.append("OWASP · GDPR · ISO 27001 · NIST aligned", style="dim")
    console.print(Panel(banner, border_style="cyan"))


def validate_target(target: str) -> str:
    """Validate domain or IP. Returns the target if valid, raises ValueError if not."""
    # Try IP first
    try:
        ip = ipaddress.ip_address(target)
        for private_range in PRIVATE_IP_RANGES:
            if ip in private_range:
                raise ValueError(
                    f"Target '{target}' is a private/loopback address. "
                    "Only public targets are permitted."
                )
        return target
    except ValueError as e:
        # If it's our private IP error, re-raise it
        if "private/loopback" in str(e):
            raise

    # Try domain
    if DOMAIN_REGEX.match(target):
        return target

    raise ValueError(
        f"Invalid target '{target}'. "
        "Please provide a valid domain (e.g. example.com) or public IP address."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seceng3n",
        description="SecEng3N-info — Passive OSINT Security Intelligence Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py example.com
  python run.py example.com --json report.json
  python run.py example.com --verbose
  python run.py example.com --geo --json report.json

LEGAL NOTICE:
  This tool performs passive OSINT only. Use exclusively on domains
  you own or have explicit written authorization to analyze.
        """,
    )
    parser.add_argument(
        "target",
        help="Domain or public IP address to analyze (e.g. example.com)",
    )
    parser.add_argument(
        "--json",
        metavar="FILEPATH",
        help="Export full intelligence report to a JSON file",
    )
    parser.add_argument(
        "--geo",
        action="store_true",
        help="Enable geolocation enrichment (requires GEOGREEPY_API_KEY in .env)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose/debug output to console",
    )
    return parser


def main():
    print_banner()

    parser = build_parser()
    args = parser.parse_args()

    # Validate target
    try:
        target = validate_target(args.target)
    except ValueError as e:
        console.print(f"\n[bold red][ERROR][/bold red] {e}")
        sys.exit(1)

    options = {
        "json_export": args.json,
        "geo": args.geo,
        "verbose": args.verbose,
    }

    console.print(f"\n[bold white]Starting scan for:[/bold white] [cyan]{target}[/cyan]\n")

    # Import here to avoid circular imports at module level
    from app.core.orchestrator import Orchestrator

    try:
        orchestrator = Orchestrator(target=target, options=options)
        report = orchestrator.run()

        from app.reporting.formatter import format_report
        format_report(report)

        if options["json_export"]:
            from app.reporting.exporter import export_json
            export_json(report, options["json_export"])

    except Exception as e:
        console.print(f"\n[bold red][FATAL][/bold red] {e}")
        if options["verbose"]:
            import traceback
            console.print_exception()
        sys.exit(1)
