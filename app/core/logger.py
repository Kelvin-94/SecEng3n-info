"""
Structured audit logger — SecEng3N-info
Two streams: runtime.log (general) and audit.log (compliance trail).
"""

import logging
import os
from logging.handlers import RotatingFileHandler

LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)

LOG_FORMAT = "[%(levelname)s] %(asctime)s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def _build_logger(name: str, log_file: str, level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        handler = RotatingFileHandler(
            os.path.join(LOG_DIR, log_file),
            maxBytes=5 * 1024 * 1024,  # 5MB
            backupCount=3,
        )
        handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
        logger.addHandler(handler)

    return logger


# Runtime logger — general execution events
runtime_logger = _build_logger("runtime", "runtime.log")

# Audit logger — compliance trail, never suppressed
audit_logger = _build_logger("audit", "audit.log")


def get_runtime_logger(verbose: bool = False) -> logging.Logger:
    """Returns runtime logger, adding console handler if verbose."""
    if verbose and not any(
        isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler)
        for h in runtime_logger.handlers
    ):
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
        runtime_logger.addHandler(console_handler)
    return runtime_logger


def get_audit_logger() -> logging.Logger:
    return audit_logger


def log_audit(collector: str, target: str, action: str = "COLLECT") -> None:
    audit_logger.info(
        f"[AUDIT] collector={collector} | target={target} | action={action} | mode=PASSIVE"
    )
