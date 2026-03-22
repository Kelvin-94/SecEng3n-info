# SecEng3N-info

> Passive OSINT Security Intelligence Engine — v1.0.0

A CLI-based passive intelligence tool that transforms a domain or IP address into a structured security and technology profile. Built with strict legal and ethical boundaries, full auditability, and a clean modular architecture.

---

## 1. Project Overview

**What it does:**
- Accepts a domain or IP address as input
- Passively gathers technology and hosting intelligence from W3Techs and Netcraft
- Normalizes all data into a unified schema
- Produces a risk score (0–100) based on observable security signals
- Outputs a formatted CLI report and optional JSON export

**What it does NOT do:**
- No port scanning
- No banner grabbing
- No active probing or exploitation
- No persistent storage of target data beyond the session

**Who it's for:**
Security engineers, threat analysts, and developers performing authorized reconnaissance, technology audits, or security posture assessments on domains they own or have explicit authorization to analyze.

---

## 2. Legal & Ethical Boundaries

> **IMPORTANT: Use only on domains you own or have explicit written authorization to analyze.**

This tool is designed exclusively for passive OSINT — it only queries publicly available third-party intelligence platforms (W3Techs, Netcraft). It does not connect directly to target infrastructure.

**Compliance alignment:**
- **GDPR**: Data minimization enforced — only fields necessary for the intelligence output are retained
- **ISO 27001**: Full audit trail written to `logs/audit.log` for every collector invocation and export
- **OWASP**: No active scanning, no exploitation, no credential exposure
- **NIST**: Passive reconnaissance only, aligned with responsible disclosure principles

**Prohibited uses:**
- Scanning domains without authorization
- Using output to facilitate attacks or unauthorized access
- Circumventing the `PASSIVE_MODE=true` enforcement

---

## 3. Architecture Overview

```
INPUT (CLI)
  → COMPLIANCE GUARD (passive enforcement before anything runs)
    → ORCHESTRATOR (pipeline controller)
      → W3Techs Collector (technology stack)
      → Netcraft Collector (hosting & infrastructure)
    → NORMALIZER (unified IntelligenceReport schema)
    → ANALYZER (risk scoring engine)
    → REPORTER (CLI output + JSON export)
```

**Key design principles:**
- No layer reaches backward into a prior layer
- All collector output passes through normalization before analysis
- Compliance guard is non-bypassable — called before any collection
- Each module is independently testable with mocked dependencies

---

## 4. Installation

**Prerequisites:**
- Python 3.9 or higher
- pip

```bash
# Clone the repository
git clone https://github.com/yourname/seceng3n-info.git
cd seceng3n-info

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate          # macOS / Linux
# venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt
```

---

## 5. Configuration

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
```

| Variable | Default | Description |
|----------|---------|-------------|
| `GEOGREEPY_API_KEY` | _(empty)_ | API key for geolocation enrichment (V2 feature) |
| `REQUEST_TIMEOUT` | `10` | HTTP timeout in seconds for collector requests |
| `LOG_LEVEL` | `INFO` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `TOOL_VERSION` | `1.0.0` | Tool version string (do not change) |
| `PASSIVE_MODE` | `true` | Passive enforcement — **must remain `true`** |

---

## 6. Usage Examples

**Basic scan:**
```bash
python run.py example.com
```

**Export full report to JSON:**
```bash
python run.py example.com --json report.json
```

**Verbose mode (debug output to console):**
```bash
python run.py example.com --verbose
```

**Geolocation enrichment flag (requires API key in .env):**
```bash
python run.py example.com --geo --json report.json
```

**Run with Docker:**
```bash
docker build -t seceng3n-info .
docker run --rm seceng3n-info example.com
docker run --rm -v $(pwd)/output:/app/output seceng3n-info example.com --json output/report.json
```

---

## 7. Output Reference

**CLI output:**
```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SecEng3N-info  |  Intelligence Report
  Target: example.com  |  Scanned: 2025-01-15 14:32:01 UTC
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  TECHNOLOGIES
  ├─ CMS:          WordPress 6.4
  ├─ Web Server:   Apache
  ├─ Language:     PHP 8.1
  ├─ JavaScript:   jQuery 3.6, React 18
  └─ CDN:          Cloudflare

  HOSTING
  ├─ Provider:     Amazon AWS
  ├─ ISP:          Amazon.com Inc.
  ├─ Country:      United States
  ├─ OS:           Linux
  └─ First Seen:   2001-08-16

  SECURITY
  ├─ HTTPS:        ✓ Enabled
  └─ Netcraft:     Low Risk

  RISK ASSESSMENT
  └─ Score: 15/100  |  Rating: ✔ LOW

  [COMPLIANCE] Passive OSINT only. No active scanning performed.
```

**JSON output structure:**
```json
{
  "domain": "example.com",
  "scan_timestamp": "2025-01-15 14:32:01 UTC",
  "technologies": {
    "cms": "WordPress 6.4",
    "web_server": "Apache",
    "language": "PHP 8.1",
    "javascript_frameworks": ["jQuery 3.6", "React 18"],
    "cdn": "Cloudflare"
  },
  "hosting": {
    "provider": "Amazon AWS",
    "isp": "Amazon.com Inc.",
    "country": "United States",
    "os": "Linux",
    "first_seen": "2001-08-16"
  },
  "security": {
    "https_enabled": true,
    "netcraft_risk_rating": "Low"
  },
  "risk_score": 15,
  "risk_label": "Low",
  "risk_factors": ["No CDN detected (+5)", "..."],
  "collector_statuses": {
    "w3techs": "success",
    "netcraft": "success"
  },
  "tool_version": "1.0.0",
  "export_timestamp": "2025-01-15 14:32:05 UTC"
}
```

---

## 8. Risk Scoring Methodology

| Rule | Condition | Score Impact |
|------|-----------|-------------|
| HTTPS missing | `https_enabled == false` | +25 |
| CMS detected | Any CMS found | +10 |
| Outdated CMS | Version ≥ 2 major versions behind known latest | +15 |
| Unknown web server | `web_server == null` | +10 |
| No CDN | `cdn == null` | +5 |
| Non-Five-Eyes hosting | Country outside US/UK/CA/AU/NZ | +5 |
| Netcraft High risk | `netcraft_risk_rating == "High"` | +20 |
| Established domain | `first_seen` > 10 years ago | −5 |

**Labels:**
- `0–30` → **Low**
- `31–60` → **Medium**
- `61–100` → **High**

---

## 9. Compliance Framework

| Framework | Implementation |
|-----------|----------------|
| **GDPR** | Data minimization via `compliance/guard.py` — only approved fields retained per collection |
| **ISO 27001** | Rotating audit log (`logs/audit.log`) captures every collector invocation and export with timestamp |
| **OWASP** | No active scanning, no exploitation, no credentials exposed or stored |
| **NIST** | Passive reconnaissance only, aligned with SP 800-115 responsible information gathering |

---

## 10. Extending the Engine — Adding a New Collector

1. Create `app/collectors/your_source.py`
2. Inherit from `BaseCollector`:
   ```python
   from app.collectors.base import BaseCollector

   class YourSourceCollector(BaseCollector):
       name = "your_source"
       source_url = "https://your-source.com/{target}"
       is_passive = True  # Must always be True

       def collect(self, target: str) -> dict:
           self.validate_passivity()
           # ... fetch and parse ...
           return {"source": self.name, "target": target, "status": "success", ...}
   ```
3. Register it in `app/core/orchestrator.py`:
   ```python
   from app.collectors.your_source import YourSourceCollector
   collectors = [W3TechsCollector(), NetcraftCollector(), YourSourceCollector()]
   ```
4. Update `app/processing/normalizer.py` to extract your collector's data into the unified schema
5. Add tests to `tests/test_collectors.py`

---

## 11. Running Tests

```bash
# Run all tests
pytest tests/ -v

# Run a specific test file
pytest tests/test_analyzer.py -v

# Run with coverage
pip install pytest-cov
pytest tests/ --cov=app --cov-report=term-missing
```

---

## 12. Disclaimer

> This tool is provided for authorized security research and educational purposes only.
> The author assumes no liability for misuse. You are solely responsible for ensuring
> you have explicit written authorization before analyzing any domain or IP address
> that you do not own. Unauthorized use may violate computer fraud laws in your jurisdiction.
