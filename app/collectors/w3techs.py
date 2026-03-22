"""
W3Techs Collector — SecEng3N-info
Passively fetches technology stack data from w3techs.com.
"""

import requests
from bs4 import BeautifulSoup
from app.collectors.base import BaseCollector
from app.core.logger import get_runtime_logger
from app.core.config import config

_logger = get_runtime_logger()

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; SecEng3N-info/1.0; "
        "Passive OSINT Research Tool; +https://github.com/seceng3n)"
    )
}


class W3TechsCollector(BaseCollector):
    name = "w3techs"
    source_url = "https://w3techs.com/sites/info/{target}"
    is_passive = True

    def collect(self, target: str) -> dict:
        self.validate_passivity()
        url = self.source_url.format(target=target)
        _logger.info(f"[W3Techs] Fetching: {url}")

        try:
            response = requests.get(
                url,
                headers=HEADERS,
                timeout=config.request_timeout,
                allow_redirects=True,
            )
        except requests.exceptions.Timeout:
            _logger.warning(f"[W3Techs] Timeout after {config.request_timeout}s for {target}")
            return self._empty_result(target, "timeout")
        except requests.exceptions.ConnectionError as e:
            _logger.warning(f"[W3Techs] Connection error for {target}: {e}")
            return self._empty_result(target, "connection_error")

        if response.status_code == 403:
            _logger.warning(f"[W3Techs] 403 Forbidden for {target} — access blocked")
            return self._empty_result(target, "access_denied")
        elif response.status_code == 404:
            _logger.info(f"[W3Techs] 404 — no data found for {target}")
            return self._empty_result(target, "no_data")
        elif response.status_code == 429:
            _logger.warning(f"[W3Techs] 429 Rate limited for {target}")
            return self._empty_result(target, "rate_limited")
        elif response.status_code >= 500:
            _logger.warning(f"[W3Techs] Server error {response.status_code} for {target}")
            return self._empty_result(target, f"server_error_{response.status_code}")
        elif response.status_code != 200:
            _logger.warning(f"[W3Techs] Unexpected status {response.status_code} for {target}")
            return self._empty_result(target, f"http_{response.status_code}")

        return self._parse(target, response.text)

    def _parse(self, target: str, html: str) -> dict:
        soup = BeautifulSoup(html, "lxml")
        technologies = {
            "cms": None,
            "web_server": None,
            "language": None,
            "javascript": [],
            "cdn": None,
        }
        https_enabled = False

        # W3Techs structures data in tech info tables
        # Each technology category is a row with a label and value
        try:
            tech_rows = soup.select("table.w3techs_information tr")
            for row in tech_rows:
                cells = row.find_all("td")
                if len(cells) < 2:
                    continue
                label = cells[0].get_text(strip=True).lower()
                value_cell = cells[1]
                links = value_cell.find_all("a")
                values = [a.get_text(strip=True) for a in links] if links else [value_cell.get_text(strip=True)]

                if "content management" in label or "cms" in label:
                    technologies["cms"] = values[0] if values else None
                elif "web server" in label:
                    technologies["web_server"] = values[0] if values else None
                elif "programming language" in label or "server-side" in label:
                    technologies["language"] = values[0] if values else None
                elif "javascript" in label:
                    technologies["javascript"] = values
                elif "content delivery" in label or "cdn" in label:
                    technologies["cdn"] = values[0] if values else None

            # HTTPS detection — look for SSL/HTTPS indicators
            page_text = soup.get_text().lower()
            if "https" in page_text and ("ssl" in page_text or "tls" in page_text):
                https_enabled = True

            # Also check the URL scheme mentioned on the page
            ssl_section = soup.find(string=lambda t: t and "ssl certificate" in t.lower())
            if ssl_section:
                https_enabled = True

        except Exception as e:
            _logger.warning(f"[W3Techs] Parse error for {target}: {e}")
            return self._empty_result(target, "parse_error")

        # If we got no data at all, return no_data
        if all(v is None or v == [] for v in technologies.values()):
            _logger.info(f"[W3Techs] No technology data extracted for {target}")
            return self._empty_result(target, "no_data")

        _logger.info(f"[W3Techs] Successfully collected data for {target}")
        return {
            "source": self.name,
            "target": target,
            "status": "success",
            "technologies": technologies,
            "https": https_enabled,
        }

    def _empty_result(self, target: str, status: str) -> dict:
        return {
            "source": self.name,
            "target": target,
            "status": status,
            "technologies": {
                "cms": None,
                "web_server": None,
                "language": None,
                "javascript": [],
                "cdn": None,
            },
            "https": False,
        }
