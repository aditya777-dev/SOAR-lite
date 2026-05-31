import requests
from typing import Dict, Any
from .base import BaseProvider


class ShodanProvider(BaseProvider):
    """Shodan Internet DB enrichment provider."""

    name = "shodan"
    supported_ioc_types = ("ip",)
    _HOST_URL = "https://api.shodan.io/shodan/host/{ip}?key={key}"
    _DNS_URL  = "https://api.shodan.io/dns/resolve?hostnames={domain}&key={key}"
    # InternetDB is free - no API key required for basic info
    _INETDB_URL = "https://internetdb.shodan.io/{ip}"

    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        self._throttle()
        # Try full API first; fall back to InternetDB (free, no key required)
        if self.api_key:
            return self._enrich_ip_full(ip)
        return self._enrich_ip_internetdb(ip)

    def _enrich_ip_internetdb(self, ip: str) -> Dict[str, Any]:
        try:
            resp = requests.get(
                self._INETDB_URL.format(ip=ip),
                timeout=self.timeout,
            )
            if resp.status_code == 404:
                return {
                    "provider": self.name,
                    "ioc": ip,
                    "ioc_type": "ip",
                    "malicious": False,
                    "score": 0.0,
                    "source": "internetdb",
                    "note": "No data found",
                }
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.RequestException as e:
            return self._error_response(ip, str(e))

        vulns = data.get("vulns", [])
        tags = data.get("tags", [])
        open_ports = data.get("ports", [])
        hostnames = data.get("hostnames", [])
        cpes = data.get("cpes", [])

        malicious = bool(vulns) or "honeypot" in tags or "malicious" in tags
        return {
            "provider": self.name,
            "ioc": ip,
            "ioc_type": "ip",
            "malicious": malicious,
            "score": min(len(vulns) * 0.1, 1.0),
            "open_ports": open_ports,
            "hostnames": hostnames,
            "tags": tags,
            "vulns": vulns,
            "cpes": cpes,
            "source": "internetdb",
        }

    def _enrich_ip_full(self, ip: str) -> Dict[str, Any]:
        self._throttle()
        try:
            resp = requests.get(
                self._HOST_URL.format(ip=ip, key=self.api_key),
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.HTTPError as e:
            return self._error_response(ip, f"HTTP {e.response.status_code}")
        except requests.exceptions.RequestException as e:
            return self._error_response(ip, str(e))

        vulns = list(data.get("vulns", {}).keys())
        ports = [item.get("port") for item in data.get("data", [])]
        tags  = data.get("tags", [])
        return {
            "provider": self.name,
            "ioc": ip,
            "ioc_type": "ip",
            "malicious": bool(vulns),
            "score": min(len(vulns) * 0.1, 1.0),
            "open_ports": ports,
            "hostnames": data.get("hostnames", []),
            "org": data.get("org", ""),
            "country": data.get("country_name", ""),
            "city": data.get("city", ""),
            "isp": data.get("isp", ""),
            "os": data.get("os", ""),
            "tags": tags,
            "vulns": vulns,
            "source": "shodan_api",
        }

    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        return self._error_response(domain, "Use IP lookup for Shodan domain resolution")

    def enrich_hash(self, hash_value: str) -> Dict[str, Any]:
        return self._error_response(hash_value, "Shodan does not support hash lookups")
