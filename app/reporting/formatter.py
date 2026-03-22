"""
CLI Formatter — SecEng3N-info
Renders the IntelligenceReport as a styled terminal report using Rich.
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.rule import Rule
from rich import box

from app.models.schema import IntelligenceReport

console = Console()


def _risk_color(label: str) -> str:
    return {"Low": "green", "Medium": "yellow", "High": "red"}.get(label, "white")


def _bool_icon(value: bool) -> str:
    return "[green]✓ Enabled[/green]" if value else "[red]✗ Not Detected[/red]"


def _val(value, fallback: str = "[dim]Unknown[/dim]") -> str:
    if value is None or value == "" or value == []:
        return fallback
    if isinstance(value, list):
        return ", ".join(value) if value else fallback
    return str(value)


def format_report(report: IntelligenceReport) -> None:
    console.print()
    console.rule("[bold cyan]SecEng3N-info  |  Intelligence Report[/bold cyan]")
    console.print(
        f"  [bold white]Target:[/bold white] [cyan]{report.domain}[/cyan]  "
        f"[dim]|[/dim]  [bold white]Scanned:[/bold white] [dim]{report.scan_timestamp}[/dim]"
    )
    console.rule()
    console.print()

    # --- TECHNOLOGIES ---
    console.print("  [bold underline white]TECHNOLOGIES[/bold underline white]")
    tech = report.technologies
    console.print(f"  ├─ [dim]CMS:[/dim]           {_val(tech.cms)}")
    console.print(f"  ├─ [dim]Web Server:[/dim]    {_val(tech.web_server)}")
    console.print(f"  ├─ [dim]Language:[/dim]      {_val(tech.language)}")
    console.print(f"  ├─ [dim]JavaScript:[/dim]    {_val(tech.javascript_frameworks)}")
    console.print(f"  └─ [dim]CDN:[/dim]           {_val(tech.cdn)}")
    console.print()

    # --- HOSTING ---
    console.print("  [bold underline white]HOSTING[/bold underline white]")
    host = report.hosting
    console.print(f"  ├─ [dim]Provider:[/dim]      {_val(host.provider)}")
    console.print(f"  ├─ [dim]ISP:[/dim]           {_val(host.isp)}")
    console.print(f"  ├─ [dim]Country:[/dim]       {_val(host.country)}")
    console.print(f"  ├─ [dim]OS:[/dim]            {_val(host.os)}")
    console.print(f"  └─ [dim]First Seen:[/dim]    {_val(host.first_seen)}")
    console.print()

    # --- SECURITY ---
    console.print("  [bold underline white]SECURITY[/bold underline white]")
    sec = report.security
    console.print(f"  ├─ [dim]HTTPS:[/dim]         {_bool_icon(sec.https_enabled)}")
    console.print(f"  └─ [dim]Netcraft:[/dim]      {_val(sec.netcraft_risk_rating)} Risk")
    console.print()

    # --- RISK ASSESSMENT ---
    console.print("  [bold underline white]RISK ASSESSMENT[/bold underline white]")
    score = report.risk_score if report.risk_score is not None else 0
    label = report.risk_label or "Unknown"
    color = _risk_color(label)
    label_icon = {"Low": "✔", "Medium": "⚠", "High": "✖"}.get(label, "?")

    console.print(
        f"  └─ Score: [bold {color}]{score}/100[/bold {color}]  "
        f"|  Rating: [{color}]{label_icon} {label.upper()}[/{color}]"
    )

    if report.risk_factors:
        console.print()
        console.print("  [bold underline white]RISK FACTORS[/bold underline white]")
        for i, factor in enumerate(report.risk_factors):
            prefix = "  └─" if i == len(report.risk_factors) - 1 else "  ├─"
            console.print(f"{prefix} [dim]{factor}[/dim]")

    # --- COLLECTOR STATUS ---
    console.print()
    console.print("  [bold underline white]COLLECTOR STATUS[/bold underline white]")
    statuses = report.collector_statuses
    items = list(statuses.items())
    for i, (collector, status) in enumerate(items):
        prefix = "  └─" if i == len(items) - 1 else "  ├─"
        color = "green" if status == "success" else "yellow"
        console.print(f"{prefix} [dim]{collector}:[/dim] [{color}]{status}[/{color}]")

    console.print()
    console.rule()
    console.print(
        "  [bold green][COMPLIANCE][/bold green] [dim]Passive OSINT only. "
        "No active scanning performed.[/dim]"
    )
    console.rule()
    console.print()
