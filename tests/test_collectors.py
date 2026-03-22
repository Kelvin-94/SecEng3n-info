"""
Tests — Collectors
Mocks all HTTP calls. No real network requests.
"""

import pytest
from unittest.mock import patch, MagicMock
from app.collectors.w3techs import W3TechsCollector
from app.collectors.netcraft import NetcraftCollector
from app.collectors.base import BaseCollector


# ─── W3Techs ───────────────────────────────────────────────────────────────

W3TECHS_SAMPLE_HTML = """
<html><body>
<table class="w3techs_information">
  <tr><td>Content Management System</td><td><a>WordPress 6.4</a></td></tr>
  <tr><td>Web Server</td><td><a>Apache</a></td></tr>
  <tr><td>Programming Language</td><td><a>PHP 8.1</a></td></tr>
  <tr><td>JavaScript Library</td><td><a>jQuery 3.6</a><a>React 18</a></td></tr>
  <tr><td>Content Delivery Network</td><td><a>Cloudflare</a></td></tr>
</table>
<p>SSL Certificate and HTTPS TLS enabled</p>
</body></html>
"""

W3TECHS_EMPTY_HTML = "<html><body><p>No data</p></body></html>"


class TestW3TechsCollector:
    def setup_method(self):
        self.collector = W3TechsCollector()

    def test_collector_is_passive(self):
        assert self.collector.is_passive is True

    def test_validate_passivity(self):
        assert self.collector.validate_passivity() is True

    def test_inherits_base(self):
        assert isinstance(self.collector, BaseCollector)

    @patch("app.collectors.w3techs.requests.get")
    def test_successful_collection(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = W3TECHS_SAMPLE_HTML
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")

        assert result["source"] == "w3techs"
        assert result["target"] == "example.com"
        assert result["status"] == "success"
        assert result["technologies"]["cms"] == "WordPress 6.4"
        assert result["technologies"]["web_server"] == "Apache"
        assert result["technologies"]["language"] == "PHP 8.1"
        assert "jQuery 3.6" in result["technologies"]["javascript"]
        assert result["technologies"]["cdn"] == "Cloudflare"

    @patch("app.collectors.w3techs.requests.get")
    def test_handles_403(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")

        assert result["status"] == "access_denied"
        assert result["technologies"]["cms"] is None

    @patch("app.collectors.w3techs.requests.get")
    def test_handles_404(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")
        assert result["status"] == "no_data"

    @patch("app.collectors.w3techs.requests.get")
    def test_handles_429_rate_limit(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")
        assert result["status"] == "rate_limited"

    @patch("app.collectors.w3techs.requests.get")
    def test_handles_500_server_error(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")
        assert result["status"] == "server_error_500"

    @patch("app.collectors.w3techs.requests.get")
    def test_handles_timeout(self, mock_get):
        import requests
        mock_get.side_effect = requests.exceptions.Timeout()

        result = self.collector.collect("example.com")
        assert result["status"] == "timeout"

    @patch("app.collectors.w3techs.requests.get")
    def test_handles_connection_error(self, mock_get):
        import requests
        mock_get.side_effect = requests.exceptions.ConnectionError("refused")

        result = self.collector.collect("example.com")
        assert result["status"] == "connection_error"

    @patch("app.collectors.w3techs.requests.get")
    def test_empty_page_returns_no_data(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = W3TECHS_EMPTY_HTML
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")
        assert result["status"] == "no_data"

    def test_empty_result_structure(self):
        result = self.collector._empty_result("example.com", "test_status")
        assert result["source"] == "w3techs"
        assert result["target"] == "example.com"
        assert result["status"] == "test_status"
        assert result["technologies"]["cms"] is None
        assert result["technologies"]["javascript"] == []
        assert result["https"] is False

    def test_is_passive_cannot_be_overridden_to_false(self):
        """Collector must always be passive."""
        self.collector.is_passive = False
        with pytest.raises(RuntimeError, match="is_passive=False"):
            self.collector.validate_passivity()


# ─── Netcraft ──────────────────────────────────────────────────────────────

NETCRAFT_SAMPLE_HTML = """
<html><body>
<table>
  <tr><td>Hosting Company</td><td>Amazon AWS</td></tr>
  <tr><td>ISP</td><td>Amazon.com Inc.</td></tr>
  <tr><td>Country</td><td>United States</td></tr>
  <tr><td>Operating System</td><td>Linux</td></tr>
  <tr><td>Netcraft First Seen</td><td>2001-08-16</td></tr>
  <tr><td>Risk Rating</td><td>Low</td></tr>
</table>
</body></html>
"""


class TestNetcraftCollector:
    def setup_method(self):
        self.collector = NetcraftCollector()

    def test_collector_is_passive(self):
        assert self.collector.is_passive is True

    def test_inherits_base(self):
        assert isinstance(self.collector, BaseCollector)

    @patch("app.collectors.netcraft.requests.get")
    def test_successful_collection(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.url = "https://sitereport.netcraft.com/?url=example.com"
        mock_resp.text = NETCRAFT_SAMPLE_HTML
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")

        assert result["source"] == "netcraft"
        assert result["target"] == "example.com"
        assert result["status"] == "success"
        assert result["hosting"]["provider"] == "Amazon AWS"
        assert result["hosting"]["country"] == "United States"

    @patch("app.collectors.netcraft.requests.get")
    def test_detects_login_redirect(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.url = "https://sitereport.netcraft.com/login?next=something"
        mock_resp.text = "<html>Login required</html>"
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")
        assert result["status"] == "access_limited"

    @patch("app.collectors.netcraft.requests.get")
    def test_handles_403(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_resp.url = "https://sitereport.netcraft.com/?url=example.com"
        mock_get.return_value = mock_resp

        result = self.collector.collect("example.com")
        assert result["status"] == "access_denied"

    @patch("app.collectors.netcraft.requests.get")
    def test_handles_timeout(self, mock_get):
        import requests
        mock_get.side_effect = requests.exceptions.Timeout()

        result = self.collector.collect("example.com")
        assert result["status"] == "timeout"

    def test_empty_result_structure(self):
        result = self.collector._empty_result("example.com", "test")
        assert result["source"] == "netcraft"
        assert result["hosting"]["provider"] is None
        assert result["risk_rating"] is None

    def test_is_passive_cannot_be_false(self):
        self.collector.is_passive = False
        with pytest.raises(RuntimeError):
            self.collector.validate_passivity()
