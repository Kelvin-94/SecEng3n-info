"""
Tests — Analyzer
Tests each risk rule individually and boundary label mapping.
"""

from app.processing.analyzer import analyze
from app.processing.normalizer import normalize
from app.models.schema import (
    IntelligenceReport,
    TechnologyProfile,
    HostingProfile,
    SecurityProfile,
)


def make_report(**kwargs) -> IntelligenceReport:
    """Helper: build a minimal clean report, override fields via kwargs."""
    tech = kwargs.get("technologies", TechnologyProfile())
    hosting = kwargs.get("hosting", HostingProfile())
    security = kwargs.get("security", SecurityProfile(https_enabled=True))  # Safe default

    return IntelligenceReport(
        domain="example.com",
        scan_timestamp="2025-01-01 00:00:00 UTC",
        technologies=tech,
        hosting=hosting,
        security=security,
    )


class TestAnalyzerRules:

    def test_https_missing_adds_25(self):
        report = make_report(security=SecurityProfile(https_enabled=False))
        result = analyze(report)
        assert result.risk_score >= 25
        assert any("HTTPS" in f for f in result.risk_factors)

    def test_https_present_no_penalty(self):
        report = make_report(security=SecurityProfile(https_enabled=True))
        result = analyze(report)
        assert not any("HTTPS not detected" in f for f in result.risk_factors)

    def test_cms_detected_adds_10(self):
        report = make_report(
            technologies=TechnologyProfile(cms="Drupal"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert any("CMS detected" in f for f in result.risk_factors)
        assert result.risk_score >= 10

    def test_outdated_cms_adds_15(self):
        """WordPress 4.x is 2 major versions behind v6 — triggers +15."""
        report = make_report(
            technologies=TechnologyProfile(cms="WordPress 4.0"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert any("outdated" in f.lower() for f in result.risk_factors)

    def test_current_cms_no_outdated_penalty(self):
        """WordPress 6.x should not trigger outdated rule."""
        report = make_report(
            technologies=TechnologyProfile(cms="WordPress 6.4"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert not any("outdated" in f.lower() for f in result.risk_factors)

    def test_unknown_web_server_adds_10(self):
        report = make_report(
            technologies=TechnologyProfile(web_server=None),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert any("Web server unknown" in f for f in result.risk_factors)

    def test_known_web_server_no_penalty(self):
        report = make_report(
            technologies=TechnologyProfile(web_server="Nginx"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert not any("Web server unknown" in f for f in result.risk_factors)

    def test_no_cdn_adds_5(self):
        report = make_report(
            technologies=TechnologyProfile(cdn=None),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert any("No CDN" in f for f in result.risk_factors)

    def test_cdn_present_no_penalty(self):
        report = make_report(
            technologies=TechnologyProfile(cdn="Cloudflare"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert not any("No CDN" in f for f in result.risk_factors)

    def test_non_five_eyes_country_adds_5(self):
        report = make_report(
            hosting=HostingProfile(country="Russia"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert any("Five Eyes" in f for f in result.risk_factors)

    def test_five_eyes_country_no_flag(self):
        for country in ["United States", "United Kingdom", "Canada", "Australia", "New Zealand"]:
            report = make_report(
                hosting=HostingProfile(country=country),
                security=SecurityProfile(https_enabled=True),
            )
            result = analyze(report)
            assert not any("Five Eyes" in f for f in result.risk_factors), \
                f"{country} should not trigger Five Eyes flag"

    def test_netcraft_high_risk_adds_20(self):
        report = make_report(
            security=SecurityProfile(https_enabled=True, netcraft_risk_rating="High"),
        )
        result = analyze(report)
        assert any("Netcraft" in f and "High" in f for f in result.risk_factors)
        assert result.risk_score >= 20

    def test_netcraft_low_risk_no_penalty(self):
        report = make_report(
            security=SecurityProfile(https_enabled=True, netcraft_risk_rating="Low"),
        )
        result = analyze(report)
        assert not any("Netcraft" in f and "High" in f for f in result.risk_factors)

    def test_old_domain_reduces_score(self):
        report = make_report(
            hosting=HostingProfile(first_seen="2005-01-01"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert any("10 years" in f for f in result.risk_factors)

    def test_new_domain_no_age_reduction(self):
        report = make_report(
            hosting=HostingProfile(first_seen="2023-01-01"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert not any("10 years" in f for f in result.risk_factors)

    def test_invalid_date_does_not_crash(self):
        report = make_report(
            hosting=HostingProfile(first_seen="not-a-date"),
            security=SecurityProfile(https_enabled=True),
        )
        result = analyze(report)
        assert result.risk_score is not None  # Should complete without error


class TestRiskLabelBoundaries:
    """Test label mapping at boundary values."""

    def _report_with_score(self, target_score: int) -> IntelligenceReport:
        """Build a report that will produce approximately the target score."""
        # Score components we can control:
        # No HTTPS = +25, no web server = +10, no CDN = +5 = 40 (Medium)
        # No HTTPS = +25 alone = 25 (Low boundary)

        if target_score <= 5:
            # Minimal score: HTTPS on, CDN present, web server known
            return make_report(
                technologies=TechnologyProfile(web_server="Nginx", cdn="Cloudflare"),
                security=SecurityProfile(https_enabled=True),
            )
        elif target_score <= 30:
            # Low range: just no CDN (+5)
            return make_report(
                technologies=TechnologyProfile(web_server="Nginx", cdn=None),
                security=SecurityProfile(https_enabled=True),
            )
        else:
            # Medium range: no HTTPS (+25) + no web server (+10) + no CDN (+5) = 40
            return make_report(
                technologies=TechnologyProfile(web_server=None, cdn=None),
                security=SecurityProfile(https_enabled=False),
            )

    def test_score_0_is_low(self):
        report = make_report(
            technologies=TechnologyProfile(web_server="Nginx", cdn="Cloudflare"),
            security=SecurityProfile(https_enabled=True),
            hosting=HostingProfile(country="United States"),
        )
        result = analyze(report)
        assert result.risk_label == "Low"

    def test_score_30_is_low(self):
        # No HTTPS (+25) + No CDN (+5) = 30
        report = make_report(
            technologies=TechnologyProfile(web_server="Nginx", cdn=None),
            security=SecurityProfile(https_enabled=False),
            hosting=HostingProfile(country="United States"),
        )
        result = analyze(report)
        assert result.risk_score == 30
        assert result.risk_label == "Low"

    def test_score_31_is_medium(self):
        # No HTTPS (+25) + No CDN (+5) + No web server (+10) = 40 → Medium
        report = make_report(
            technologies=TechnologyProfile(web_server=None, cdn=None),
            security=SecurityProfile(https_enabled=False),
            hosting=HostingProfile(country="United States"),
        )
        result = analyze(report)
        assert result.risk_score > 30
        assert result.risk_label == "Medium"

    def test_score_60_is_medium(self):
        # Force a score close to 60
        # No HTTPS (+25) + CMS (+10) + no web server (+10) + no CDN (+5) + non-5eyes (+5) = 55
        report = make_report(
            technologies=TechnologyProfile(cms="Drupal", web_server=None, cdn=None),
            security=SecurityProfile(https_enabled=False),
            hosting=HostingProfile(country="Germany"),
        )
        result = analyze(report)
        assert result.risk_score <= 60
        assert result.risk_label == "Medium"

    def test_score_over_60_is_high(self):
        # No HTTPS (+25) + CMS (+10) + outdated CMS (+15) + no web server (+10) +
        # no CDN (+5) + Netcraft High (+20) = 85
        report = make_report(
            technologies=TechnologyProfile(cms="WordPress 4.0", web_server=None, cdn=None),
            security=SecurityProfile(https_enabled=False, netcraft_risk_rating="High"),
        )
        result = analyze(report)
        assert result.risk_score > 60
        assert result.risk_label == "High"

    def test_score_clamped_at_100(self):
        """Score must never exceed 100."""
        report = make_report(
            technologies=TechnologyProfile(cms="WordPress 4.0", web_server=None, cdn=None),
            security=SecurityProfile(https_enabled=False, netcraft_risk_rating="High"),
            hosting=HostingProfile(country="Unknown Country"),
        )
        result = analyze(report)
        assert result.risk_score <= 100

    def test_score_clamped_at_0(self):
        """Score must never go below 0."""
        # Old domain (-5) with everything else perfect
        report = make_report(
            technologies=TechnologyProfile(web_server="Nginx", cdn="Cloudflare"),
            security=SecurityProfile(https_enabled=True),
            hosting=HostingProfile(country="United States", first_seen="2005-01-01"),
        )
        result = analyze(report)
        assert result.risk_score >= 0

    def test_risk_factors_list_populated(self):
        report = make_report(security=SecurityProfile(https_enabled=False))
        result = analyze(report)
        assert isinstance(result.risk_factors, list)
        assert len(result.risk_factors) > 0

    def test_clean_target_has_empty_factors(self):
        report = make_report(
            technologies=TechnologyProfile(web_server="Nginx", cdn="Cloudflare"),
            security=SecurityProfile(https_enabled=True),
            hosting=HostingProfile(country="United States"),
        )
        result = analyze(report)
        assert result.risk_factors == [] or result.risk_score == 0
