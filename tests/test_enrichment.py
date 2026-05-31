"""Tests for the enrichment engine and providers (mocked API calls)."""
import pytest
import responses as resp_mock
import json
from unittest.mock import patch, MagicMock

from soar_lite.parser.extractors.ioc import IOCSet


# ─── VirusTotal Provider Tests ────────────────────────────────────────────────

class TestVirusTotalProvider:
    @resp_mock.activate
    def test_enrich_ip_malicious(self):
        from soar_lite.enrichment.providers.virustotal import VirusTotalProvider
        ip = "45.33.32.156"
        resp_mock.add(
            resp_mock.GET,
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 10, "suspicious": 2,
                            "harmless": 50, "undetected": 5,
                        },
                        "reputation": -50,
                        "country": "DE",
                        "as_owner": "Hetzner",
                    }
                }
            },
            status=200,
        )
        provider = VirusTotalProvider("test_key", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["malicious"] is True
        assert result["malicious_votes"] == 10
        assert result["country"] == "DE"
        assert result["score"] > 0

    @resp_mock.activate
    def test_enrich_ip_clean(self):
        from soar_lite.enrichment.providers.virustotal import VirusTotalProvider
        ip = "8.8.8.8"
        resp_mock.add(
            resp_mock.GET,
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}},
            status=200,
        )
        provider = VirusTotalProvider("test_key", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["malicious"] is False

    @resp_mock.activate
    def test_enrich_domain(self):
        from soar_lite.enrichment.providers.virustotal import VirusTotalProvider
        domain = "evil.example.com"
        resp_mock.add(
            resp_mock.GET,
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            json={"data": {"attributes": {
                "last_analysis_stats": {"malicious": 5, "harmless": 60},
                "registrar": "BadRegistrar",
                "categories": {"TrendMicro": "malware"},
            }}},
            status=200,
        )
        provider = VirusTotalProvider("test_key", rate_limit=0)
        result = provider.enrich_domain(domain)
        assert result["malicious"] is True
        assert result["ioc_type"] == "domain"

    @resp_mock.activate
    def test_enrich_hash(self):
        from soar_lite.enrichment.providers.virustotal import VirusTotalProvider
        h = "d41d8cd98f00b204e9800998ecf8427e"
        resp_mock.add(
            resp_mock.GET,
            f"https://www.virustotal.com/api/v3/files/{h}",
            json={"data": {"attributes": {
                "last_analysis_stats": {"malicious": 30, "harmless": 10},
                "type_description": "PE32 executable",
                "meaningful_name": "malware.exe",
                "size": 102400,
            }}},
            status=200,
        )
        provider = VirusTotalProvider("test_key", rate_limit=0)
        result = provider.enrich_hash(h)
        assert result["malicious"] is True
        assert result["file_type"] == "PE32 executable"

    @resp_mock.activate
    def test_http_error_returns_error_response(self):
        from soar_lite.enrichment.providers.virustotal import VirusTotalProvider
        ip = "1.2.3.4"
        resp_mock.add(
            resp_mock.GET,
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            status=403,
        )
        provider = VirusTotalProvider("bad_key", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert "error" in result

    @resp_mock.activate
    def test_enrich_url(self):
        import base64
        from soar_lite.enrichment.providers.virustotal import VirusTotalProvider
        url = "http://evil.com/malware"
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        resp_mock.add(
            resp_mock.GET,
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            json={"data": {"attributes": {
                "last_analysis_stats": {"malicious": 3, "harmless": 60}
            }}},
            status=200,
        )
        provider = VirusTotalProvider("test_key", rate_limit=0)
        result = provider.enrich_url(url)
        assert result["malicious"] is True
        assert result["ioc_type"] == "url"


# ─── AbuseIPDB Provider Tests ─────────────────────────────────────────────────

class TestAbuseIPDBProvider:
    @resp_mock.activate
    def test_enrich_ip_high_confidence(self):
        from soar_lite.enrichment.providers.abuseipdb import AbuseIPDBProvider
        ip = "185.220.101.47"
        resp_mock.add(
            resp_mock.GET,
            "https://api.abuseipdb.com/api/v2/check",
            json={"data": {
                "abuseConfidenceScore": 98,
                "countryCode": "NL",
                "usageType": "Tor Exit Node",
                "isp": "DigitalOcean",
                "domain": "digitalocean.com",
                "totalReports": 500,
                "lastReportedAt": "2023-10-10T12:00:00+00:00",
                "isTor": True,
                "isPublic": True,
            }},
            status=200,
        )
        provider = AbuseIPDBProvider("test_key", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["malicious"] is True
        assert result["abuse_confidence_score"] == 98
        assert result["is_tor"] is True
        assert result["country"] == "NL"

    @resp_mock.activate
    def test_enrich_ip_clean(self):
        from soar_lite.enrichment.providers.abuseipdb import AbuseIPDBProvider
        ip = "8.8.8.8"
        resp_mock.add(
            resp_mock.GET,
            "https://api.abuseipdb.com/api/v2/check",
            json={"data": {"abuseConfidenceScore": 0, "totalReports": 0,
                           "isPublic": True, "isTor": False}},
            status=200,
        )
        provider = AbuseIPDBProvider("test_key", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["malicious"] is False

    def test_domain_not_supported(self):
        from soar_lite.enrichment.providers.abuseipdb import AbuseIPDBProvider
        provider = AbuseIPDBProvider("test_key", rate_limit=0)
        result = provider.enrich_domain("evil.com")
        assert "error" in result

    def test_hash_not_supported(self):
        from soar_lite.enrichment.providers.abuseipdb import AbuseIPDBProvider
        provider = AbuseIPDBProvider("test_key", rate_limit=0)
        result = provider.enrich_hash("d41d8cd98f00b204e9800998ecf8427e")
        assert "error" in result


# ─── Shodan Provider Tests ────────────────────────────────────────────────────

class TestShodanProvider:
    @resp_mock.activate
    def test_enrich_ip_internetdb(self):
        from soar_lite.enrichment.providers.shodan import ShodanProvider
        ip = "45.33.32.156"
        resp_mock.add(
            resp_mock.GET,
            f"https://internetdb.shodan.io/{ip}",
            json={
                "ip": ip,
                "ports": [22, 80, 443],
                "hostnames": ["scanme.shodan.io"],
                "tags": ["self-signed"],
                "vulns": ["CVE-2021-44228"],
                "cpes": ["cpe:/a:apache:log4j"],
            },
            status=200,
        )
        provider = ShodanProvider("", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["open_ports"] == [22, 80, 443]
        assert "CVE-2021-44228" in result["vulns"]
        assert result["malicious"] is True

    @resp_mock.activate
    def test_enrich_ip_not_found(self):
        from soar_lite.enrichment.providers.shodan import ShodanProvider
        ip = "1.2.3.4"
        resp_mock.add(
            resp_mock.GET,
            f"https://internetdb.shodan.io/{ip}",
            status=404,
        )
        provider = ShodanProvider("", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["malicious"] is False

    def test_domain_not_supported(self):
        from soar_lite.enrichment.providers.shodan import ShodanProvider
        provider = ShodanProvider("", rate_limit=0)
        result = provider.enrich_domain("example.com")
        assert "error" in result


# ─── AlienVault Provider Tests ────────────────────────────────────────────────

class TestAlienVaultProvider:
    @resp_mock.activate
    def test_enrich_ip_with_pulses(self):
        from soar_lite.enrichment.providers.alienvault import AlienVaultProvider
        ip = "91.108.4.11"
        resp_mock.add(
            resp_mock.GET,
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            json={
                "country_name": "Russia",
                "asn": "AS62041",
                "pulse_info": {
                    "count": 5,
                    "tags": ["malware", "botnet"],
                    "pulses": [{"name": "Known Malware C2"}, {"name": "TOR Exit Node"}],
                },
            },
            status=200,
        )
        resp_mock.add(
            resp_mock.GET,
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/reputation",
            json={"reputation": {"threat_score": 8}},
            status=200,
        )
        provider = AlienVaultProvider("test_key", rate_limit=0)
        result = provider.enrich_ip(ip)
        assert result["malicious"] is True
        assert result["pulse_count"] == 5
        assert result["country"] == "Russia"

    @resp_mock.activate
    def test_enrich_domain(self):
        from soar_lite.enrichment.providers.alienvault import AlienVaultProvider
        domain = "malware.example.ru"
        resp_mock.add(
            resp_mock.GET,
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
            json={"pulse_info": {"count": 3, "tags": [], "pulses": []}},
            status=200,
        )
        provider = AlienVaultProvider("test_key", rate_limit=0)
        result = provider.enrich_domain(domain)
        assert result["malicious"] is True
        assert result["pulse_count"] == 3

    @resp_mock.activate
    def test_enrich_hash(self):
        from soar_lite.enrichment.providers.alienvault import AlienVaultProvider
        h = "d41d8cd98f00b204e9800998ecf8427e"
        resp_mock.add(
            resp_mock.GET,
            f"https://otx.alienvault.com/api/v1/indicators/file/{h}/general",
            json={"pulse_info": {"count": 10, "tags": ["ransomware"], "pulses": []}},
            status=200,
        )
        resp_mock.add(
            resp_mock.GET,
            f"https://otx.alienvault.com/api/v1/indicators/file/{h}/analysis",
            json={"analysis": {"info": {"results": {"malware_families": ["WannaCry"]}}}},
            status=200,
        )
        provider = AlienVaultProvider("test_key", rate_limit=0)
        result = provider.enrich_hash(h)
        assert result["malicious"] is True
        assert "WannaCry" in result["malware_families"]


# ─── Enrichment Engine Tests ──────────────────────────────────────────────────

class TestEnrichmentEngine:
    def test_no_providers_when_no_keys(self):
        with patch("config.Config.available_providers", return_value=[]):
            from soar_lite.enrichment.engine import EnrichmentEngine
            engine = EnrichmentEngine(providers=[])
            assert engine.active_providers == []

    def test_enrich_empty_ioc_set(self):
        with patch("config.Config.available_providers", return_value=[]):
            from soar_lite.enrichment.engine import EnrichmentEngine
            engine = EnrichmentEngine(providers=[])
            iocs = IOCSet()
            results = engine.enrich_ioc_set(iocs)
            assert results == []

    def test_enrichment_result_threat_levels(self):
        from soar_lite.enrichment.engine import EnrichmentResult
        clean = EnrichmentResult("8.8.8.8", "ip", [{"provider": "vt", "malicious": False, "score": 0.0}])
        low   = EnrichmentResult("1.1.1.1", "ip", [{"provider": "vt", "malicious": True, "score": 0.1}])
        med   = EnrichmentResult("2.2.2.2", "ip", [{"provider": "vt", "malicious": True, "score": 0.5}])
        high  = EnrichmentResult("3.3.3.3", "ip", [{"provider": "vt", "malicious": True, "score": 0.9}])
        assert clean.threat_level == "CLEAN"
        assert low.threat_level == "LOW"
        assert med.threat_level == "MEDIUM"
        assert high.threat_level == "HIGH"

    def test_enrichment_result_to_dict(self):
        from soar_lite.enrichment.engine import EnrichmentResult
        r = EnrichmentResult("8.8.8.8", "ip", [{"provider": "vt", "malicious": False, "score": 0.0}])
        d = r.to_dict()
        assert d["ioc"] == "8.8.8.8"
        assert d["ioc_type"] == "ip"
        assert "threat_level" in d
        assert "findings" in d

    def test_max_score_calculation(self):
        from soar_lite.enrichment.engine import EnrichmentResult
        r = EnrichmentResult("1.2.3.4", "ip", [
            {"provider": "vt", "malicious": True, "score": 0.6},
            {"provider": "abuse", "malicious": True, "score": 0.9},
        ])
        assert r.max_score == 0.9

    def test_is_malicious_any_provider(self):
        from soar_lite.enrichment.engine import EnrichmentResult
        r = EnrichmentResult("1.2.3.4", "ip", [
            {"provider": "vt", "malicious": False, "score": 0.0},
            {"provider": "abuse", "malicious": True, "score": 0.5},
        ])
        assert r.is_malicious is True
