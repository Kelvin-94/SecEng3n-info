"""
Data models — SecEng3N-info
Unified schema for all intelligence data. Single source of truth.
"""

from typing import Optional, List, Dict
from pydantic import BaseModel


class TechnologyProfile(BaseModel):
    cms: Optional[str] = None
    web_server: Optional[str] = None
    language: Optional[str] = None
    javascript_frameworks: List[str] = []
    cdn: Optional[str] = None


class HostingProfile(BaseModel):
    provider: Optional[str] = None
    isp: Optional[str] = None
    country: Optional[str] = None
    os: Optional[str] = None
    first_seen: Optional[str] = None


class SecurityProfile(BaseModel):
    https_enabled: bool = False
    netcraft_risk_rating: Optional[str] = None


class IntelligenceReport(BaseModel):
    domain: str
    scan_timestamp: str
    technologies: TechnologyProfile = TechnologyProfile()
    hosting: HostingProfile = HostingProfile()
    security: SecurityProfile = SecurityProfile()
    risk_score: Optional[int] = None
    risk_label: Optional[str] = None
    risk_factors: List[str] = []
    collector_statuses: Dict[str, str] = {}
    export_timestamp: Optional[str] = None
    tool_version: Optional[str] = None
