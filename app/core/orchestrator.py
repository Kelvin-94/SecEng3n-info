"""
Orchestrator — SecEng3N-info
Central controller. Manages the full scan pipeline.
Calls compliance guard → collectors → normalizer → analyzer.
"""

from app.compliance.guard import enforce_passive_mode, log_compliance_checkpoint
from app.collectors.base import BaseCollector
from app.collectors.w3techs import W3TechsCollector
from app.collectors.netcraft import NetcraftCollector
from app.processing.normalizer import normalize
from app.processing.analyzer import analyze
from app.models.schema import IntelligenceReport
from app.core.logger import get_runtime_logger
from app.core.config import config
from rich.console import Console

console = Console()
_logger = get_runtime_logger()


class IntelligenceGatheringError(Exception):
    pass


class Orchestrator:
    def __init__(self, target: str, options: dict):
        self.target = target
        self.options = options
        self.verbose = options.get("verbose", False)
        self._logger = get_runtime_logger(verbose=self.verbose)

    def run(self) -> IntelligenceReport:
        self._logger.info(f"[Orchestrator] Starting scan for {self.target}")

        # Step 1: Compliance check — must pass before any collection
        enforce_passive_mode()

        # Step 2: Geolocation placeholder
        if self.options.get("geo"):
            self._handle_geo()

        # Step 3: Run collectors
        collectors = [W3TechsCollector(), NetcraftCollector()]
        raw_results = []

        for collector in collectors:
            result = self._run_collector(collector)
            if result:
                raw_results.append(result)

        if not raw_results:
            raise IntelligenceGatheringError(
                f"All collectors failed for '{self.target}'. "
                "Check your network connection and try again."
            )

        # Step 4: Normalize
        self._logger.info("[Orchestrator] Normalizing collected data")
        report = normalize(self.target, raw_results)

        # Step 5: Analyze
        self._logger.info("[Orchestrator] Running risk analysis")
        report = analyze(report)

        self._logger.info(f"[Orchestrator] Pipeline complete for {self.target}")
        return report

    def _run_collector(self, collector: BaseCollector) -> dict | None:
        """Run a single collector. Returns result dict or None on failure."""
        log_compliance_checkpoint(target=self.target, collector=collector.name)
        console.print(f"  [dim]→ Running {collector.name} collector...[/dim]")
        self._logger.info(f"[Orchestrator] Invoking collector: {collector.name}")

        try:
            result = collector.collect(self.target)
            status = result.get("status", "unknown")
            self._logger.info(
                f"[Orchestrator] Collector '{collector.name}' completed: status={status}"
            )
            return result
        except Exception as e:
            self._handle_collector_failure(collector.name, e)
            return None

    def _handle_collector_failure(self, collector_name: str, error: Exception) -> None:
        """Log collector failure without crashing the pipeline."""
        self._logger.warning(
            f"[Orchestrator] Collector '{collector_name}' failed: "
            f"{type(error).__name__}: {error}"
        )
        console.print(
            f"  [yellow][WARNING][/yellow] "
            f"Collector '{collector_name}' failed: {type(error).__name__}"
        )

    def _handle_geo(self) -> None:
        """GeoGreepy geolocation enrichment — V1 placeholder."""
        # TODO: V2 — GeoGreepy integration
        if not config.geogreepy_api_key:
            console.print(
                "[yellow][GEO][/yellow] Geolocation enrichment requires a GeoGreepy API key. "
                "Set GEOGREEPY_API_KEY in .env"
            )
        else:
            console.print(
                "[dim][GEO][/dim] GeoGreepy integration enabled "
                "(V1 placeholder — implement in V2)"
            )
        self._logger.info("[Orchestrator] GeoGreepy placeholder invoked")
