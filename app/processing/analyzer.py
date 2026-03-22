"""
Analyzer — SecEng3N-info
Applies intelligence rules to produce a risk score and label.
Operates only on normalized IntelligenceReport objects.
"""

from datetime import datetime, timezone
from app.models.schema import IntelligenceReport
from app.core.logger import get_runtime_logger

_logger = get_runtime_logger()

# Five Eyes countries — used as a trust signal (not punitive)
FIVE_EYES = {"United States", "United Kingdom", "Canada", "Australia", "New Zealand"}

# Known CMS names for version extraction
CMS_LATEST_MAJOR = {
    "wordpress": 6,
    "drupal": 10,
    "joomla": 5,
    "magento": 2,
    "shopify": None,  # SaaS — no version concern
}


def _extract_major_version(version_string: str) -> int | None:
    """Extract the major version number from a string like 'WordPress 5.2.1'."""
    if not version_string:
        return None
    parts = version_string.split()
    for part in parts:
        try:
            major = int(part.split(".")[0])
            return major
        except (ValueError, IndexError):
            continue
    return None


def analyze(report: IntelligenceReport) -> IntelligenceReport:
    """
    Apply all risk rules to the normalized report.
    Populates risk_score, risk_label, and risk_factors.
    Mutates and returns the report.
    """
    _logger.info(f"[Analyzer] Running risk analysis for {report.domain}")

    score = 0
    factors = []

    # Rule 1: HTTPS missing → +25
    if not report.security.https_enabled:
        score += 25
        factors.append("HTTPS not detected (+25)")
        _logger.info("[Analyzer] Rule triggered: HTTPS missing")

    # Rule 2: CMS detected → +10 (expands attack surface)
    if report.technologies.cms:
        score += 10
        factors.append(f"CMS detected: {report.technologies.cms} (+10)")
        _logger.info(f"[Analyzer] Rule triggered: CMS detected ({report.technologies.cms})")

        # Rule 3: Outdated CMS version → +15
        cms_name = report.technologies.cms.lower().split()[0]
        latest = CMS_LATEST_MAJOR.get(cms_name)
        if latest:
            installed = _extract_major_version(report.technologies.cms)
            if installed and (latest - installed) >= 2:
                score += 15
                factors.append(
                    f"Potentially outdated CMS (v{installed}, latest major: v{latest}) (+15)"
                )
                _logger.info(f"[Analyzer] Rule triggered: Outdated CMS v{installed}")

    # Rule 4: Unknown web server → +10
    if not report.technologies.web_server:
        score += 10
        factors.append("Web server unknown (+10)")
        _logger.info("[Analyzer] Rule triggered: Unknown web server")

    # Rule 5: No CDN → +5
    if not report.technologies.cdn:
        score += 5
        factors.append("No CDN detected (+5)")
        _logger.info("[Analyzer] Rule triggered: No CDN")

    # Rule 6: Non-Five-Eyes hosting country → +5 (flag, not punitive)
    if report.hosting.country and report.hosting.country not in FIVE_EYES:
        score += 5
        factors.append(f"Hosting country outside Five Eyes: {report.hosting.country} (+5)")
        _logger.info(f"[Analyzer] Rule triggered: Non-Five-Eyes country ({report.hosting.country})")

    # Rule 7: Netcraft High risk → +20
    if report.security.netcraft_risk_rating and \
            report.security.netcraft_risk_rating.lower() == "high":
        score += 20
        factors.append("Netcraft risk rating: High (+20)")
        _logger.info("[Analyzer] Rule triggered: Netcraft High risk")

    # Rule 8: Old domain (>10 years) → -5 (age as trust signal)
    if report.hosting.first_seen:
        try:
            first_seen = datetime.strptime(report.hosting.first_seen, "%Y-%m-%d")
            age_years = (datetime.now() - first_seen).days / 365
            if age_years > 10:
                score -= 5
                factors.append(
                    f"Domain age > 10 years (established trust signal) (-5)"
                )
                _logger.info(f"[Analyzer] Rule triggered: Domain age {age_years:.1f}y > 10y")
        except (ValueError, TypeError):
            pass  # Date format unrecognised — skip rule

    # Clamp score to 0–100
    score = max(0, min(100, score))

    # Map to label
    if score <= 30:
        label = "Low"
    elif score <= 60:
        label = "Medium"
    else:
        label = "High"

    report.risk_score = score
    report.risk_label = label
    report.risk_factors = factors

    _logger.info(
        f"[Analyzer] Risk assessment complete: score={score} label={label} "
        f"factors={len(factors)}"
    )
    return report
