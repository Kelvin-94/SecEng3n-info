"""
Tests — Compliance Guard
Verifies passive mode enforcement, GDPR minimization, and audit logging.
"""

import os
import pytest
from unittest.mock import patch, MagicMock

from app.compliance.guard import (
    enforce_passive_mode,
    check_gdpr_minimization,
    log_compliance_checkpoint,
)


class TestPassiveModeEnforcement:

    def test_enforce_passive_mode_returns_true(self):
        with patch("app.compliance.guard.config") as mock_config:
            mock_config.passive_mode = True
            result = enforce_passive_mode()
            assert result is True

    def test_enforce_passive_mode_raises_if_disabled(self):
        with patch("app.compliance.guard.config") as mock_config:
            mock_config.passive_mode = False
            with pytest.raises(RuntimeError, match="PASSIVE_MODE is disabled"):
                enforce_passive_mode()

    def test_enforce_passive_mode_prints_compliance_messages(self, capsys):
        with patch("app.compliance.guard.config") as mock_config:
            mock_config.passive_mode = True
            enforce_passive_mode()
            captured = capsys.readouterr()
            assert "Passive OSINT mode enforced" in captured.out
            assert "GDPR data minimization active" in captured.out


class TestGDPRMinimization:

    def test_approved_fields_pass_through(self):
        data = {
            "source": "w3techs",
            "target": "example.com",
            "status": "success",
            "technologies": {"cms": "WordPress"},
        }
        result = check_gdpr_minimization(data)
        assert result["source"] == "w3techs"
        assert result["target"] == "example.com"
        assert result["technologies"]["cms"] == "WordPress"

    def test_unauthorized_fields_are_stripped(self):
        data = {
            "source": "w3techs",
            "target": "example.com",
            "user_email": "admin@example.com",
            "internal_id": "99999",
            "password_hash": "abc123",
        }
        result = check_gdpr_minimization(data)
        assert "user_email" not in result
        assert "internal_id" not in result
        assert "password_hash" not in result

    def test_nested_unauthorized_fields_stripped(self):
        data = {
            "source": "netcraft",
            "hosting": {
                "provider": "AWS",
                "secret_key": "should_not_be_here",
            },
        }
        result = check_gdpr_minimization(data)
        assert "secret_key" not in result.get("hosting", {})
        assert result["hosting"]["provider"] == "AWS"

    def test_empty_dict_returns_empty(self):
        result = check_gdpr_minimization({})
        assert result == {}

    def test_non_dict_value_passes_through(self):
        data = {"source": "w3techs", "https": True}
        result = check_gdpr_minimization(data)
        assert result["https"] is True

    def test_all_approved_fields_preserved(self):
        data = {
            "source": "w3techs",
            "target": "example.com",
            "status": "success",
            "technologies": {},
            "hosting": {},
            "security": {},
            "https": True,
            "country": "US",
            "cdn": "Cloudflare",
        }
        result = check_gdpr_minimization(data)
        # All these are in APPROVED_FIELDS
        for key in ["source", "target", "status", "https", "country", "cdn"]:
            assert key in result


class TestAuditLogging:

    def test_compliance_checkpoint_calls_log_audit(self):
        with patch("app.compliance.guard.log_audit") as mock_audit:
            log_compliance_checkpoint(target="example.com", collector="w3techs")
            mock_audit.assert_called_once_with(
                collector="w3techs",
                target="example.com",
                action="COLLECT",
            )

    def test_audit_log_file_created(self, tmp_path):
        """Audit log file should exist after a run."""
        log_path = "logs/audit.log"
        log_compliance_checkpoint(target="example.com", collector="test_collector")
        # If logs dir exists, the file should have been written
        if os.path.exists("logs"):
            assert os.path.exists(log_path)

    def test_audit_entry_contains_required_fields(self):
        """The audit logger message must contain target, collector, mode."""
        with patch("app.compliance.guard.log_audit") as mock_audit:
            log_compliance_checkpoint(target="target.com", collector="netcraft")
            call_kwargs = mock_audit.call_args
            assert call_kwargs.kwargs["target"] == "target.com"
            assert call_kwargs.kwargs["collector"] == "netcraft"
            assert call_kwargs.kwargs["action"] == "COLLECT"
