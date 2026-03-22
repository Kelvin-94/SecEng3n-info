"""
Base Collector Interface — SecEng3N-info
All collectors must inherit from BaseCollector. No exceptions.
"""

from abc import ABC, abstractmethod


class BaseCollector(ABC):
    name: str = "base"
    source_url: str = ""
    is_passive: bool = True  # Must ALWAYS be True. Enforced by compliance guard.

    @abstractmethod
    def collect(self, target: str) -> dict:
        """
        Perform passive data collection for the given target.
        Must return a dict conforming to the raw collector schema.
        Must NEVER perform active scanning, port probing, or exploitation.
        """
        pass

    def validate_passivity(self) -> bool:
        """Called by orchestrator to confirm passive flag before execution."""
        if not self.is_passive:
            raise RuntimeError(
                f"[SECURITY] Collector '{self.name}' has is_passive=False. "
                "Active collectors are not permitted in SecEng3N-info."
            )
        return True
