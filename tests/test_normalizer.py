"""
Tests — Normalizer
Verifies schema unification and GDPR field filtering.
"""

from app.processing.normalizer import normalize
from app.models.schema import IntelligenceReport


W3TECHS_FULL = {
    "source": "w3techs",
    "target": "example.com",
    "status": "success",
    "technologies": {
        "cms": "WordPress 6.4",
        "web_server": "Apache",
        "language": "PHP 8.1",
        "javascript": ["jQuery 3.6", "React 18"],
        "cdn": "Cloudflare",
    },
    "https": True,
}

NETCRAFT_FULL = {
    "source": "netcraft",
    "target": "example.com",
    "status": "success",
    "hosting": {
        "provider": "Amazon AWS",
        "isp": "Amazon.com Inc.",
        "country": "United States",
        "os": "Linux",
        "first_seen": "2001-08-16",
    },
    "risk_rating": "Low",
}


class TestNormalizer:
    def test_full_normalization(self):
        report = normalize("example.com", [W3TECHS_FULL, NETCRAFT_FULL])

        assert isinstance(report, IntelligenceReport)
        assert report.domain == "example.com"
        assert report.technologies.cms == "WordPress 6.4"
        assert report.technologies.web_server == "Apache"
        assert report.technologies.language == "PHP 8.1"
        assert "jQuery 3.6" in report.technologies.javascript_frameworks
        assert report.technologies.cdn == "Cloudflare"
        assert report.hosting.provider == "Amazon AWS"
        assert report.hosting.country == "United States"
        assert report.hosting.first_seen == "2001-08-16"
        assert report.security.https_enabled is True
        assert report.security.netcraft_risk_rating == "Low"

    def test_partial_data_w3techs_only(self):
        """Normalization succeeds with only W3Techs data."""
        report = normalize("example.com", [W3TECHS_FULL])

        assert report.domain == "example.com"
        assert report.technologies.cms == "WordPress 6.4"
        # Hosting fields should be None (not crash)
        assert report.hosting.provider is None
        assert report.hosting.country is None
        assert report.security.netcraft_risk_rating is None

    def test_partial_data_netcraft_only(self):
        """Normalization succeeds with only Netcraft data."""
        report = normalize("example.com", [NETCRAFT_FULL])

        assert report.hosting.provider == "Amazon AWS"
        # Tech fields should be None
        assert report.technologies.cms is None
        assert report.technologies.web_server is None
        assert report.security.https_enabled is False

    def test_empty_collectors(self):
        """Normalization with no collector data produces a valid empty report."""
        report = normalize("example.com", [])

        assert report.domain == "example.com"
        assert report.technologies.cms is None
        assert report.hosting.provider is None
        assert report.security.https_enabled is False

    def test_collector_statuses_recorded(self):
        report = normalize("example.com", [W3TECHS_FULL, NETCRAFT_FULL])

        assert "w3techs" in report.collector_statuses
        assert "netcraft" in report.collector_statuses
        assert report.collector_statuses["w3techs"] == "success"
        assert report.collector_statuses["netcraft"] == "success"

    def test_failed_collector_status_recorded(self):
        failed = {**NETCRAFT_FULL, "status": "timeout"}
        report = normalize("example.com", [W3TECHS_FULL, failed])

        assert report.collector_statuses["netcraft"] == "timeout"

    def test_javascript_list_preserved(self):
        report = normalize("example.com", [W3TECHS_FULL])
        assert isinstance(report.technologies.javascript_frameworks, list)
        assert len(report.technologies.javascript_frameworks) == 2

    def test_javascript_string_coerced_to_list(self):
        """If a collector returns JS as a string, normalizer converts to list."""
        w3 = {**W3TECHS_FULL, "technologies": {**W3TECHS_FULL["technologies"], "javascript": "jQuery"}}
        report = normalize("example.com", [w3])
        assert isinstance(report.technologies.javascript_frameworks, list)

    def test_gdpr_unauthorized_fields_stripped(self):
        """Fields outside the approved schema must be removed."""
        dirty = {
            **W3TECHS_FULL,
            "user_email": "admin@example.com",
            "internal_id": "12345",
        }
        report = normalize("example.com", [dirty])
        # The report should not expose unauthorized fields
        dump = report.model_dump()
        assert "user_email" not in str(dump)
        assert "internal_id" not in str(dump)

    def test_scan_timestamp_is_set(self):
        report = normalize("example.com", [W3TECHS_FULL])
        assert report.scan_timestamp is not None
        assert len(report.scan_timestamp) > 0
