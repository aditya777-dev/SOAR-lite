# SOAR Lite

A CLI-based **Security Orchestration, Automation and Response** platform that ingests raw logs, extracts Indicators of Compromise (IOCs), and enriches them with free threat intelligence APIs.

## Features

- **Log Parser Engine** — supports syslog (RFC 3164/5424), Windows Event Log (XML), Apache/Nginx access logs, JSON/NDJSON logs
- **IOC Extractor** — automatically extracts IPs, domains, hashes (MD5/SHA1/SHA256), URLs, user agents
- **IOC Enrichment Engine** — queries VirusTotal, AbuseIPDB, Shodan, AlienVault OTX
- **Threat Reports** — console (colored), JSON, and plain-text output
- **PowerShell Wrapper** — `scripts/soar_lite.ps1` for Windows convenience

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure API keys
cp .env.example .env
# Edit .env with your API keys

# 3. Parse a log file (no API keys needed)
python main.py parse tests/sample_logs/sample_apache.log

# 4. Full pipeline with enrichment
python main.py run tests/sample_logs/sample.syslog --output-json report.json

# 5. Check configured providers
python main.py providers
```

## Commands

| Command | Description |
|---------|-------------|
| `parse <files...>` | Parse log files, extract and display IOCs |
| `enrich <files...>` | Parse + enrich IOCs via threat intel APIs |
| `run <files...>` | Full pipeline: parse + enrich + report |
| `providers` | Show configured API providers |

### Options

```
--format {syslog,windows_event,apache_nginx,json_log}   Force a log format
--providers {virustotal,abuseipdb,shodan,alienvault}+   Select providers
--include-private                                         Include RFC-1918 IPs
--output-json PATH                                        Save JSON report
--output-txt PATH                                         Save text report
--no-color                                                Disable colored output
```

## API Keys (Free Tiers)

| Provider | Free Tier | Register At |
|----------|-----------|-------------|
| VirusTotal | 4 req/min, 500/day | https://www.virustotal.com |
| AbuseIPDB | 1,000 req/day | https://www.abuseipdb.com |
| Shodan | InternetDB (no key required) | https://account.shodan.io |
| AlienVault OTX | Unlimited (free) | https://otx.alienvault.com |

## Supported Log Formats

### Syslog (RFC 3164 & 5424)
```
<13>Jan 15 08:00:01 webserver01 sshd[1234]: Failed password from 45.33.32.156
```

### Windows Event Log (XML)
```xml
<Event xmlns="..."><System><EventID>4625</EventID>...</System></Event>
```

### Apache/Nginx Access Log
```
198.51.100.5 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 1024
```

### JSON / NDJSON
```json
{"timestamp": "2023-10-10T13:55:36Z", "level": "ERROR", "src_ip": "45.33.32.156", "message": "Attack detected"}
```

## Running Tests

```bash
pip install pytest pytest-cov responses
pytest --cov=soar_lite -v
```

## PowerShell Usage (Windows)

```powershell
.\scripts\soar_lite.ps1 parse C:\logs\auth.log
.\scripts\soar_lite.ps1 run C:\logs\access.log --output-json C:\reports\threat.json
```

## Project Structure

```
SOAR-lite/
├── main.py                    # CLI entry point
├── config.py                  # API key configuration
├── requirements.txt
├── .env.example               # API key template
├── soar_lite/
│   ├── parser/
│   │   ├── engine.py          # Log parser orchestrator
│   │   ├── formats/           # Syslog, Windows, Apache, JSON parsers
│   │   └── extractors/        # IOC extraction (IPs, domains, hashes, URLs)
│   ├── enrichment/
│   │   ├── engine.py          # Enrichment orchestrator
│   │   └── providers/         # VirusTotal, AbuseIPDB, Shodan, AlienVault
│   └── report/
│       └── generator.py       # Console, JSON, text report generation
├── tests/
│   ├── test_ioc_extractor.py
│   ├── test_parser.py
│   ├── test_enrichment.py
│   └── sample_logs/           # Sample syslog, Apache, Windows XML, JSON
└── scripts/
    └── soar_lite.ps1          # PowerShell wrapper
```
