"""IOC Enrichment Engine - enriches IOCs with threat intelligence"""
import requests
import json
from typing import Dict, Any, List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
from soar_lite.config import get_config

class IOCEnrichmentEngine:
    """Enrich IOCs with threat intelligence from multiple sources"""
    
    def __init__(self):
        """Initialize IOC Enrichment Engine"""
        self.config = get_config()
        self.enriched_iocs = {}
        self.threat_report = {}
    
    def enrich(self, iocs: Dict[str, List[str]], use_parallel: bool = True) -> Dict[str, Any]:
        """Enrich IOCs with threat intelligence"""
        self.enriched_iocs = {}
        
        # Process each IOC type
        if use_parallel:
            self._enrich_parallel(iocs)
        else:
            self._enrich_sequential(iocs)
        
        # Generate threat report
        self._generate_threat_report()
        
        return self.threat_report
    
    def _enrich_sequential(self, iocs: Dict[str, List[str]]) -> None:
        """Enrich IOCs sequentially"""
        for ioc_type, values in iocs.items():
            self.enriched_iocs[ioc_type] = []
            
            for value in values:
                try:
                    enriched = self._enrich_single_ioc(value, ioc_type)
                    self.enriched_iocs[ioc_type].append(enriched)
                    time.sleep(0.5)  # Rate limiting
                except Exception as e:
                    self.enriched_iocs[ioc_type].append({
                        'value': value,
                        'type': ioc_type,
                        'error': str(e),
                        'enrichment': {}
                    })
    
    def _enrich_parallel(self, iocs: Dict[str, List[str]]) -> None:
        """Enrich IOCs in parallel"""
        tasks = []
        
        for ioc_type, values in iocs.items():
            self.enriched_iocs[ioc_type] = []
            
            for value in values:
                tasks.append((ioc_type, value))
        
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {
                executor.submit(self._enrich_single_ioc, value, ioc_type): (ioc_type, value)
                for ioc_type, value in tasks
            }
            
            for future in as_completed(futures):
                ioc_type, value = futures[future]
                try:
                    enriched = future.result()
                    self.enriched_iocs[ioc_type].append(enriched)
                except Exception as e:
                    if ioc_type not in self.enriched_iocs:
                        self.enriched_iocs[ioc_type] = []
                    self.enriched_iocs[ioc_type].append({
                        'value': value,
                        'type': ioc_type,
                        'error': str(e),
                        'enrichment': {}
                    })
    
    def _enrich_single_ioc(self, value: str, ioc_type: str) -> Dict[str, Any]:
        """Enrich a single IOC"""
        enrichment = {}
        
        # Determine which enrichment methods to use based on IOC type
        if ioc_type == 'ips':
            enrichment = self._enrich_ip(value)
        elif ioc_type == 'domains':
            enrichment = self._enrich_domain(value)
        elif ioc_type.startswith('hashes_'):
            hash_type = ioc_type.replace('hashes_', '').upper()
            enrichment = self._enrich_hash(value, hash_type)
        elif ioc_type == 'urls':
            enrichment = self._enrich_url(value)
        elif ioc_type == 'user_agents':
            enrichment = self._enrich_user_agent(value)
        
        return {
            'value': value,
            'type': ioc_type,
            'enrichment': enrichment,
            'severity': self._calculate_severity(enrichment)
        }
    
    def _enrich_ip(self, ip: str) -> Dict[str, Any]:
        """Enrich IP address"""
        enrichment = {
            'abuseipdb': self._check_abuseipdb(ip),
            'shodan': self._check_shodan(ip),
        }
        return enrichment
    
    def _enrich_domain(self, domain: str) -> Dict[str, Any]:
        """Enrich domain"""
        enrichment = {
            'virustotal': self._check_virustotal_domain(domain),
            'alienvault': self._check_alienvault(domain),
        }
        return enrichment
    
    def _enrich_hash(self, hash_value: str, hash_type: str) -> Dict[str, Any]:
        """Enrich file hash"""
        enrichment = {
            'virustotal': self._check_virustotal_hash(hash_value, hash_type),
        }
        return enrichment
    
    def _enrich_url(self, url: str) -> Dict[str, Any]:
        """Enrich URL"""
        enrichment = {
            'virustotal': self._check_virustotal_url(url),
        }
        return enrichment
    
    def _enrich_user_agent(self, user_agent: str) -> Dict[str, Any]:
        """Enrich user agent"""
        # User agent analysis (no external API, local analysis)
        enrichment = {
            'malicious_patterns': self._check_malicious_ua_patterns(user_agent),
            'suspicious': self._is_suspicious_ua(user_agent)
        }
        return enrichment
    
    def _check_abuseipdb(self, ip: str) -> Optional[Dict[str, Any]]:
        """Check AbuseIPDB"""
        if not self.config.ABUSEIPDB_API_KEY:
            return None
        
        try:
            headers = {
                'Key': self.config.ABUSEIPDB_API_KEY,
                'Accept': 'application/json'
            }
            params = {'ipAddress': ip, 'maxAgeInDays': 90}
            
            response = requests.get(
                f"{self.config.ABUSEIPDB_URL}/check",
                headers=headers,
                params=params,
                timeout=self.config.API_TIMEOUT
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'abuseConfidenceScore': data.get('data', {}).get('abuseConfidenceScore', 0),
                    'totalReports': data.get('data', {}).get('totalReports', 0),
                    'usageType': data.get('data', {}).get('usageType', 'Unknown'),
                    'isp': data.get('data', {}).get('isp', 'Unknown'),
                }
        except Exception as e:
            return {'error': str(e)}
        
        return None
    
    def _check_shodan(self, ip: str) -> Optional[Dict[str, Any]]:
        """Check Shodan"""
        if not self.config.SHODAN_API_KEY:
            return None
        
        try:
            params = {'key': self.config.SHODAN_API_KEY}
            response = requests.get(
                f"{self.config.SHODAN_URL}/shodan/host/{ip}",
                params=params,
                timeout=self.config.API_TIMEOUT
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'ports': data.get('ports', []),
                    'country_code': data.get('country_code', 'Unknown'),
                    'org': data.get('org', 'Unknown'),
                    'services': len(data.get('ports', [])),
                }
        except Exception as e:
            return {'error': str(e)}
        
        return None
    
    def _check_virustotal_domain(self, domain: str) -> Optional[Dict[str, Any]]:
        """Check VirusTotal for domain"""
        if not self.config.VIRUSTOTAL_API_KEY:
            return None
        
        try:
            headers = {'x-apikey': self.config.VIRUSTOTAL_API_KEY}
            response = requests.get(
                f"{self.config.VIRUSTOTAL_URL}/domains/{domain}",
                headers=headers,
                timeout=self.config.API_TIMEOUT
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                return {
                    'reputation': attributes.get('reputation', 0),
                    'categories': attributes.get('categories', {}),
                    'last_analysis_stats': attributes.get('last_analysis_stats', {}),
                }
        except Exception as e:
            return {'error': str(e)}
        
        return None
    
    def _check_virustotal_hash(self, hash_value: str, hash_type: str) -> Optional[Dict[str, Any]]:
        """Check VirusTotal for hash"""
        if not self.config.VIRUSTOTAL_API_KEY:
            return None
        
        try:
            headers = {'x-apikey': self.config.VIRUSTOTAL_API_KEY}
            response = requests.get(
                f"{self.config.VIRUSTOTAL_URL}/files/{hash_value}",
                headers=headers,
                timeout=self.config.API_TIMEOUT
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                return {
                    'reputation': attributes.get('reputation', 0),
                    'meaningful_name': attributes.get('meaningful_name', 'Unknown'),
                    'magic': attributes.get('magic', 'Unknown'),
                    'last_analysis_stats': attributes.get('last_analysis_stats', {}),
                }
        except Exception as e:
            return {'error': str(e)}
        
        return None
    
    def _check_virustotal_url(self, url: str) -> Optional[Dict[str, Any]]:
        """Check VirusTotal for URL"""
        if not self.config.VIRUSTOTAL_API_KEY:
            return None
        
        try:
            headers = {'x-apikey': self.config.VIRUSTOTAL_API_KEY}
            response = requests.get(
                f"{self.config.VIRUSTOTAL_URL}/urls",
                headers=headers,
                timeout=self.config.API_TIMEOUT
            )
            
            if response.status_code == 200:
                return {'scanned': True, 'status': 'pending'}
        except Exception as e:
            return {'error': str(e)}
        
        return None
    
    def _check_alienvault(self, ioc: str) -> Optional[Dict[str, Any]]:
        """Check AlienVault OTX"""
        if not self.config.ALIENTVAULT_API_KEY:
            return None
        
        try:
            headers = {'X-OTX-API-KEY': self.config.ALIENTVAULT_API_KEY}
            response = requests.get(
                f"{self.config.ALIENTVAULT_URL}/indicators/domain/{ioc}",
                headers=headers,
                timeout=self.config.API_TIMEOUT
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'reputation': data.get('reputation', 0),
                    'indicator': data.get('indicator', ioc),
                    'pulse_info': data.get('pulse_info', {}),
                }
        except Exception as e:
            return {'error': str(e)}
        
        return None
    
    def _check_malicious_ua_patterns(self, user_agent: str) -> List[str]:
        """Check for malicious patterns in user agent"""
        malicious_patterns = [
            'sqlmap', 'nikto', 'nmap', 'metasploit', 'burp',
            'acunetix', 'nessus', 'openvas', 'masscan',
            'exec', 'system', 'shell_exec', 'passthru'
        ]
        
        patterns_found = [p for p in malicious_patterns if p.lower() in user_agent.lower()]
        return patterns_found
    
    def _is_suspicious_ua(self, user_agent: str) -> bool:
        """Check if user agent is suspicious"""
        suspicious_indicators = [
            'python', 'curl', 'wget', 'powershell', 'bash',
            'bot', 'scanner', 'crawler', 'monitor'
        ]
        
        return any(indicator.lower() in user_agent.lower() for indicator in suspicious_indicators)
    
    def _calculate_severity(self, enrichment: Dict[str, Any]) -> str:
        """Calculate severity based on enrichment data"""
        severity_score = 0
        
        # Check AbuseIPDB score
        if 'abuseipdb' in enrichment:
            abuseipdb = enrichment['abuseipdb']
            if isinstance(abuseipdb, dict):
                score = abuseipdb.get('abuseConfidenceScore', 0)
                severity_score += score
        
        # Check VirusTotal reputation
        if 'virustotal' in enrichment:
            virustotal = enrichment['virustotal']
            if isinstance(virustotal, dict):
                reputation = virustotal.get('reputation', 0)
                if reputation < -50:
                    severity_score += 50
                elif reputation < 0:
                    severity_score += 25
        
        # Check for malicious patterns
        if enrichment.get('malicious_patterns'):
            severity_score += 30
        
        # Determine severity level
        if severity_score >= 90:
            return 'critical'
        elif severity_score >= 70:
            return 'high'
        elif severity_score >= 40:
            return 'medium'
        elif severity_score >= 1:
            return 'low'
        else:
            return 'info'
    
    def _generate_threat_report(self) -> None:
        """Generate comprehensive threat report"""
        severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }
        
        total_iocs = 0
        ioc_by_severity = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': [],
            'info': []
        }
        
        # Count by severity
        for ioc_type, iocs in self.enriched_iocs.items():
            for ioc in iocs:
                severity = ioc.get('severity', 'info')
                severity_counts[severity] += 1
                total_iocs += 1
                ioc_by_severity[severity].append({
                    'value': ioc['value'],
                    'type': ioc_type,
                    'enrichment': ioc['enrichment']
                })
        
        self.threat_report = {
            'summary': {
                'total_iocs': total_iocs,
                'severity_distribution': severity_counts,
            },
            'iocs_by_severity': ioc_by_severity,
            'enriched_iocs': self.enriched_iocs
        }
    
    def get_threat_report(self) -> Dict[str, Any]:
        """Get the threat report"""
        return self.threat_report
    
    def export_report_json(self) -> str:
        """Export threat report as JSON"""
        return json.dumps(self.threat_report, indent=2, default=str)
    
    def export_report_txt(self) -> str:
        """Export threat report as formatted text"""
        lines = []
        lines.append("=" * 80)
        lines.append("SOAR LITE - THREAT REPORT")
        lines.append("=" * 80)
        lines.append("")
        
        # Summary
        lines.append("SUMMARY")
        lines.append("-" * 80)
        lines.append(f"Total IOCs: {self.threat_report.get('summary', {}).get('total_iocs', 0)}")
        lines.append("")
        
        severity_dist = self.threat_report.get('summary', {}).get('severity_distribution', {})
        lines.append("Severity Distribution:")
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            count = severity_dist.get(severity, 0)
            lines.append(f"  {severity.upper()}: {count}")
        
        lines.append("")
        lines.append("=" * 80)
        lines.append("")
        
        # Detailed findings
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            iocs = self.threat_report.get('iocs_by_severity', {}).get(severity, [])
            if iocs:
                lines.append(f"{severity.upper()} SEVERITY IOCs ({len(iocs)})")
                lines.append("-" * 80)
                for ioc in iocs:
                    lines.append(f"  [{ioc['type']}] {ioc['value']}")
                lines.append("")
        
        lines.append("=" * 80)
        return "\n".join(lines)
