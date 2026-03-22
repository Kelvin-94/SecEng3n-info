"""
Compliance Guard — SecEng3N-info
Enforces passive-only OSINT policy, GDPR data minimization, and audit logging.
Must be called before any collector is invoked.
"""

from app.core.logger import log_audit, get_runtime_logger
from app.core.config import config

# Fields approved for collection under GDPR minimization principle
APPROVED_FIELDS = {
    "source", "target", "status",
    "technologies", "hosting", "security",
    "cms", "web_server", "language", "javascript", "cdn", "https",
    "provider", "isp", "country", "os", "first_seen", "risk_rating",
}

_logger = get_runtime_logger()


def enforce_passive_mode() -> bool:
    """
    Confirms passive-only execution policy is active.
    Logs the compliance checkpoint. Returns True always — exists to make
    the passive posture explicit and auditable in code.
    """
    if not config.passive_mode:
        raise RuntimeError(
            "[COMPLIANCE] PASSIVE_MODE is disabled in config. "
            "SecEng3N-info must operate in passive mode only."
        )

    _logger.info("[COMPLIANCE] Passive OSINT mode enforced")
    print("[COMPLIANCE] Passive OSINT mode enforced")
    print("[COMPLIANCE] GDPR data minimization active")
    print(f"[COMPLIANCE] Audit logging enabled → logs/audit.log\n")
    return True


def check_gdpr_minimization(data: dict) -> dict:
    """
    Strips any keys from collected data not in the approved schema.
    Implements GDPR data minimization principle.
    """
    def _filter(d):
        if not isinstance(d, dict):
            return d
        return {k: _filter(v) for k, v in d.items() if k in APPROVED_FIELDS}

    filtered = _filter(data)
    removed = set(data.keys()) - set(filtered.keys())
    if removed:
        _logger.info(f"[GDPR] Minimization removed fields: {removed}")
    return filtered


def log_compliance_checkpoint(target: str, collector: str) -> None:
    """Writes a timestamped audit entry for every collector invocation."""
    log_audit(collector=collector, target=target, action="COLLECT")
    _logger.info(f"[COMPLIANCE] Checkpoint logged: collector={collector} target={target}")
