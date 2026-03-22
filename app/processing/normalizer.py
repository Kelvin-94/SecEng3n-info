"""
Normalizer — SecEng3N-info
Merges raw collector output into a unified IntelligenceReport schema.
All downstream processing uses only the normalized report.
"""

from datetime import datetime, timezone
from typing import List

from app.models.schema import (
    IntelligenceReport,
    TechnologyProfile,
    HostingProfile,
    SecurityProfile,
)
from app.compliance.guard import check_gdpr_minimization
from app.core.logger import get_runtime_logger
from app.core.config import config

_logger = get_runtime_logger()


def normalize(target: str, raw_results: List[dict]) -> IntelligenceReport:
    """
    Accept a list of raw collector dicts, merge into a single IntelligenceReport.
    Missing fields default to None / empty safely.
    """
    _logger.info(f"[Normalizer] Normalizing {len(raw_results)} collector result(s) for {target}")

    # Apply GDPR minimization to each result
    raw_results = [check_gdpr_minimization(r) for r in raw_results]

    # Build collector status map
    collector_statuses = {
        r.get("source", "unknown"): r.get("status", "unknown")
        for r in raw_results
    }

    # Extract data by source
    w3techs_data = next((r for r in raw_results if r.get("source") == "w3techs"), {})
    netcraft_data = next((r for r in raw_results if r.get("source") == "netcraft"), {})

    # --- Technology Profile ---
    tech_raw = w3techs_data.get("technologies", {})
    js_frameworks = tech_raw.get("javascript", [])
    if isinstance(js_frameworks, str):
        js_frameworks = [js_frameworks]

    technologies = TechnologyProfile(
        cms=tech_raw.get("cms"),
        web_server=tech_raw.get("web_server"),
        language=tech_raw.get("language"),
        javascript_frameworks=js_frameworks or [],
        cdn=tech_raw.get("cdn"),
    )

    # --- Hosting Profile ---
    hosting_raw = netcraft_data.get("hosting", {})
    hosting = HostingProfile(
        provider=hosting_raw.get("provider"),
        isp=hosting_raw.get("isp"),
        country=hosting_raw.get("country"),
        os=hosting_raw.get("os"),
        first_seen=hosting_raw.get("first_seen"),
    )

    # --- Security Profile ---
    https_enabled = bool(w3techs_data.get("https", False))
    netcraft_risk = netcraft_data.get("risk_rating")

    security = SecurityProfile(
        https_enabled=https_enabled,
        netcraft_risk_rating=netcraft_risk,
    )

    report = IntelligenceReport(
        domain=target,
        scan_timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        technologies=technologies,
        hosting=hosting,
        security=security,
        collector_statuses=collector_statuses,
        tool_version=config.tool_version,
    )

    _logger.info(f"[Normalizer] Normalization complete for {target}")
    return report
