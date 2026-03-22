"""
Netcraft Collector — SecEng3N-info
Passively fetches hosting and infrastructure data from Netcraft.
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


class NetcraftCollector(BaseCollector):
    name = "netcraft"
    source_url = "https://sitereport.netcraft.com/?url={target}"
    is_passive = True

    def collect(self, target: str) -> dict:
        self.validate_passivity()
        url = self.source_url.format(target=target)
        _logger.info(f"[Netcraft] Fetching: {url}")

        try:
            response = requests.get(
                url,
                headers=HEADERS,
                timeout=config.request_timeout,
                allow_redirects=True,
            )
        except requests.exceptions.Timeout:
            _logger.warning(f"[Netcraft] Timeout after {config.request_timeout}s for {target}")
            return self._empty_result(target, "timeout")
        except requests.exceptions.ConnectionError as e:
            _logger.warning(f"[Netcraft] Connection error for {target}: {e}")
            return self._empty_result(target, "connection_error")

        # Detect login-gate redirect
        if response.url and "login" in response.url.lower():
            _logger.warning(f"[Netcraft] Redirected to login page for {target} — access limited")
            return self._empty_result(target, "access_limited")

        if response.status_code == 403:
            _logger.warning(f"[Netcraft] 403 Forbidden for {target}")
            return self._empty_result(target, "access_denied")
        elif response.status_code == 404:
            _logger.info(f"[Netcraft] 404 — no data found for {target}")
            return self._empty_result(target, "no_data")
        elif response.status_code == 429:
            _logger.warning(f"[Netcraft] 429 Rate limited for {target}")
            return self._empty_result(target, "rate_limited")
        elif response.status_code >= 500:
            _logger.warning(f"[Netcraft] Server error {response.status_code} for {target}")
            return self._empty_result(target, f"server_error_{response.status_code}")
        elif response.status_code != 200:
            _logger.warning(f"[Netcraft] Unexpected status {response.status_code} for {target}")
            return self._empty_result(target, f"http_{response.status_code}")

        return self._parse(target, response.text)

    def _parse(self, target: str, html: str) -> dict:
        soup = BeautifulSoup(html, "lxml")
        hosting = {
            "provider": None,
            "isp": None,
            "country": None,
            "os": None,
            "first_seen": None,
        }
        risk_rating = None

        try:
            # Netcraft report tables contain labeled rows
            # Look for definition lists and tables with site information
            rows = soup.select("table tr, dl dt")

            # More reliable: find all text rows and match by label content
            all_rows = soup.find_all("tr")
            for row in all_rows:
                cells = row.find_all(["td", "th"])
                if len(cells) < 2:
                    continue
                label = cells[0].get_text(strip=True).lower()
                value = cells[1].get_text(strip=True)

                if not value or value == "—":
                    continue

                if "hosting company" in label or "hosting provider" in label:
                    hosting["provider"] = value
                elif "isp" in label or "internet service provider" in label:
                    hosting["isp"] = value
                elif "country" in label:
                    hosting["country"] = value
                elif "operating system" in label or "os" in label:
                    hosting["os"] = value
                elif "first seen" in label or "netcraft first" in label:
                    hosting["first_seen"] = value
                elif "risk rating" in label or "site risk" in label:
                    risk_rating = value

            # Also search definition list style layout
            dts = soup.find_all("dt")
            for dt in dts:
                dd = dt.find_next_sibling("dd")
                if not dd:
                    continue
                label = dt.get_text(strip=True).lower()
                value = dd.get_text(strip=True)

                if "hosting" in label or "provider" in label:
                    hosting["provider"] = value or hosting["provider"]
                elif "isp" in label:
                    hosting["isp"] = value or hosting["isp"]
                elif "country" in label:
                    hosting["country"] = value or hosting["country"]
                elif "os" in label or "operating" in label:
                    hosting["os"] = value or hosting["os"]
                elif "first seen" in label:
                    hosting["first_seen"] = value or hosting["first_seen"]

        except Exception as e:
            _logger.warning(f"[Netcraft] Parse error for {target}: {e}")
            return self._empty_result(target, "parse_error")

        if all(v is None for v in hosting.values()):
            _logger.info(f"[Netcraft] No hosting data extracted for {target}")
            return self._empty_result(target, "no_data")

        _logger.info(f"[Netcraft] Successfully collected data for {target}")
        return {
            "source": self.name,
            "target": target,
            "status": "success",
            "hosting": hosting,
            "risk_rating": risk_rating,
        }

    def _empty_result(self, target: str, status: str) -> dict:
        return {
            "source": self.name,
            "target": target,
            "status": status,
            "hosting": {
                "provider": None,
                "isp": None,
                "country": None,
                "os": None,
                "first_seen": None,
            },
            "risk_rating": None,
        }
