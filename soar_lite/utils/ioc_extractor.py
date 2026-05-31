"""IOC (Indicator of Compromise) extraction utilities"""
import re
import json
from typing import List, Dict, Set, Any
from collections import defaultdict

class IOCExtractor:
    """Extract indicators of compromise from logs"""
    
    # Regex patterns for different IOCs
    IP_PATTERN = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    DOMAIN_PATTERN = r'\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b'
    MD5_PATTERN = r'\b[a-fA-F0-9]{32}\b'
    SHA1_PATTERN = r'\b[a-fA-F0-9]{40}\b'
    SHA256_PATTERN = r'\b[a-fA-F0-9]{64}\b'
    URL_PATTERN = r'https?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    USER_AGENT_PATTERN = r'(?:User-Agent:|user-agent:)\s*(.+?)(?:\n|$|;)'
    
    def __init__(self):
        """Initialize IOC extractor"""
        self.extracted_iocs = defaultdict(set)
    
    def extract_from_text(self, text: str) -> Dict[str, List[str]]:
        """Extract IOCs from text"""
        self.extracted_iocs.clear()
        
        if not text:
            return {}
        
        # Extract each type of IOC
        self._extract_ips(text)
        self._extract_domains(text)
        self._extract_hashes(text)
        self._extract_urls(text)
        self._extract_user_agents(text)
        
        # Convert sets to lists
        return {k: sorted(list(v)) for k, v in self.extracted_iocs.items() if v}
    
    def _extract_ips(self, text: str) -> None:
        """Extract IP addresses"""
        ips = re.findall(self.IP_PATTERN, text)
        for ip in ips:
            if not self._is_private_ip(ip):
                self.extracted_iocs['ips'].add(ip)
    
    def _extract_domains(self, text: str) -> None:
        """Extract domains"""
        domains = re.findall(self.DOMAIN_PATTERN, text, re.IGNORECASE)
        for domain in domains:
            if len(domain) < 255 and '.' in domain:
                self.extracted_iocs['domains'].add(domain.lower())
    
    def _extract_hashes(self, text: str) -> None:
        """Extract file hashes (MD5, SHA1, SHA256)"""
        md5s = re.findall(self.MD5_PATTERN, text)
        for md5 in md5s:
            self.extracted_iocs['hashes_md5'].add(md5.lower())
        
        sha1s = re.findall(self.SHA1_PATTERN, text)
        for sha1 in sha1s:
            self.extracted_iocs['hashes_sha1'].add(sha1.lower())
        
        sha256s = re.findall(self.SHA256_PATTERN, text)
        for sha256 in sha256s:
            self.extracted_iocs['hashes_sha256'].add(sha256.lower())
    
    def _extract_urls(self, text: str) -> None:
        """Extract URLs"""
        urls = re.findall(self.URL_PATTERN, text)
        for url in urls:
            self.extracted_iocs['urls'].add(url)
    
    def _extract_user_agents(self, text: str) -> None:
        """Extract user agents"""
        user_agents = re.findall(self.USER_AGENT_PATTERN, text, re.IGNORECASE)
        for ua in user_agents:
            ua_cleaned = ua.strip()
            if ua_cleaned and len(ua_cleaned) < 500:
                self.extracted_iocs['user_agents'].add(ua_cleaned)
    
    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """Check if IP is private/reserved"""
        private_ranges = [
            r'^10\.',
            r'^172\.(1[6-9]|2[0-9]|3[01])\.',
            r'^192\.168\.',
            r'^127\.',
            r'^169\.254\.',
            r'^224\.',
        ]
        
        for pattern in private_ranges:
            if re.match(pattern, ip):
                return True
        return False
    
    def extract_from_json(self, json_data: Dict[str, Any]) -> Dict[str, List[str]]:
        """Extract IOCs from JSON structured data"""
        text = json.dumps(json_data)
        return self.extract_from_text(text)

def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Convenience function to extract IOCs"""
    extractor = IOCExtractor()
    return extractor.extract_from_text(text)
