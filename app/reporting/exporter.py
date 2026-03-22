"""
JSON Exporter — SecEng3N-info
Serializes IntelligenceReport to a JSON file.
"""

import json
from datetime import datetime, timezone
from app.models.schema import IntelligenceReport
from app.core.logger import get_runtime_logger, log_audit
from app.core.config import config

_logger = get_runtime_logger()


def export_json(report: IntelligenceReport, filepath: str) -> None:
    """Serialize the report to JSON and write to filepath."""
    report.export_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report.tool_version = config.tool_version

    data = report.model_dump()

    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)

        _logger.info(f"[Exporter] Report exported to {filepath}")
        log_audit(collector="exporter", target=report.domain, action="JSON_EXPORT")
        print(f"\n[EXPORT] Report saved → {filepath}")

    except OSError as e:
        _logger.error(f"[Exporter] Failed to write {filepath}: {e}")
        print(f"\n[ERROR] Could not write JSON export: {e}")
