import time
from typing import List, Dict, Any, Optional, Set

from ..parser.extractors.ioc import IOCSet
from .providers.base import BaseProvider
from .providers.virustotal import VirusTotalProvider
from .providers.abuseipdb import AbuseIPDBProvider
from .providers.shodan import ShodanProvider
from .providers.alienvault import AlienVaultProvider
from config import Config


class EnrichmentResult:
    def __init__(self, ioc: str, ioc_type: str, findings: List[Dict[str, Any]]):
        self.ioc = ioc
        self.ioc_type = ioc_type
        self.findings = findings

    @property
    def is_malicious(self) -> bool:
        return any(f.get("malicious") is True for f in self.findings)

    @property
    def max_score(self) -> float:
        scores = [f.get("score", 0.0) for f in self.findings
                  if f.get("score") is not None]
        return max(scores) if scores else 0.0

    @property
    def threat_level(self) -> str:
        score = self.max_score
        if score >= 0.7:
            return "HIGH"
        if score >= 0.3:
            return "MEDIUM"
        if score > 0.0 or self.is_malicious:
            return "LOW"
        return "CLEAN"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc": self.ioc,
            "ioc_type": self.ioc_type,
            "threat_level": self.threat_level,
            "max_score": self.max_score,
            "is_malicious": self.is_malicious,
            "findings": self.findings,
        }


class EnrichmentEngine:
    """
    Orchestrates IOC enrichment across multiple threat intelligence providers.
    Respects rate limits and skips providers missing API keys.
    """

    def __init__(self, providers: Optional[List[str]] = None):
        self._all_providers: List[BaseProvider] = []
        self._build_providers(providers or Config.available_providers())

    def _build_providers(self, names: List[str]) -> None:
        provider_map = {
            "virustotal": lambda: VirusTotalProvider(
                Config.VIRUSTOTAL_API_KEY,
                timeout=Config.REQUEST_TIMEOUT,
                rate_limit=Config.RATE_LIMIT_DELAY,
            ),
            "abuseipdb": lambda: AbuseIPDBProvider(
                Config.ABUSEIPDB_API_KEY,
                timeout=Config.REQUEST_TIMEOUT,
                rate_limit=Config.RATE_LIMIT_DELAY,
            ),
            "shodan": lambda: ShodanProvider(
                Config.SHODAN_API_KEY,
                timeout=Config.REQUEST_TIMEOUT,
                rate_limit=Config.RATE_LIMIT_DELAY,
            ),
            "alienvault": lambda: AlienVaultProvider(
                Config.ALIENVAULT_OTX_API_KEY,
                timeout=Config.REQUEST_TIMEOUT,
                rate_limit=Config.RATE_LIMIT_DELAY,
            ),
        }
        for name in names:
            if name in provider_map:
                self._all_providers.append(provider_map[name]())

    def _providers_for(self, ioc_type: str) -> List[BaseProvider]:
        return [p for p in self._all_providers if ioc_type in p.supported_ioc_types]

    def enrich_ioc_set(self, iocs: IOCSet,
                       max_ips: int = 50,
                       max_domains: int = 30,
                       max_hashes: int = 20,
                       max_urls: int = 20) -> List[EnrichmentResult]:
        results = []

        ip_list     = sorted(iocs.ips)[:max_ips]
        domain_list = sorted(iocs.domains)[:max_domains]
        hash_list   = sorted(iocs.hashes)[:max_hashes]
        url_list    = sorted(iocs.urls)[:max_urls]

        for ip in ip_list:
            findings = self._enrich_single("ip", ip)
            results.append(EnrichmentResult(ip, "ip", findings))

        for domain in domain_list:
            findings = self._enrich_single("domain", domain)
            results.append(EnrichmentResult(domain, "domain", findings))

        for h in hash_list:
            findings = self._enrich_single("hash", h)
            results.append(EnrichmentResult(h, "hash", findings))

        for url in url_list:
            findings = self._enrich_single("url", url)
            results.append(EnrichmentResult(url, "url", findings))

        return results

    def _enrich_single(self, ioc_type: str, ioc: str) -> List[Dict[str, Any]]:
        findings = []
        providers = self._providers_for(ioc_type)
        for provider in providers:
            try:
                if ioc_type == "ip":
                    result = provider.enrich_ip(ioc)
                elif ioc_type == "domain":
                    result = provider.enrich_domain(ioc)
                elif ioc_type == "hash":
                    result = provider.enrich_hash(ioc)
                elif ioc_type == "url":
                    result = provider.enrich_url(ioc)
                else:
                    continue
                findings.append(result)
            except Exception as e:
                findings.append({"provider": provider.name, "ioc": ioc, "error": str(e)})
        return findings

    @property
    def active_providers(self) -> List[str]:
        return [p.name for p in self._all_providers]
