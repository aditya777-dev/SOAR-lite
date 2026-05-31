import re
from dataclasses import dataclass, field
from typing import List, Set, Dict, Any

# RFC-1918 private ranges and loopback - excluded from enrichment by default
_PRIVATE_NETS = re.compile(
    r'^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.|255\.)'
)

_RE_IPV4 = re.compile(
    r'\b((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?))\b'
)

_RE_DOMAIN = re.compile(
    r'\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)'   # not a pure IP
    r'((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+[a-zA-Z]{2,})\b'
)

_RE_MD5    = re.compile(r'\b([a-fA-F0-9]{32})\b')
_RE_SHA1   = re.compile(r'\b([a-fA-F0-9]{40})\b')
_RE_SHA256 = re.compile(r'\b([a-fA-F0-9]{64})\b')

_RE_URL = re.compile(
    r'https?://[^\s\'"<>]+',
    re.IGNORECASE
)
# Trailing junk chars appended to URLs (e.g. from log quoting)
_URL_TRAIL = re.compile(r'[)\'",;>\]]+$')

_RE_UA = re.compile(
    r'(?:Mozilla/[\d.]+\s*\([^)]*\)[^\'"]*|'
    r'(?:curl|wget|python-requests|Go-http-client|libwww-perl)/[\S]+)',
    re.IGNORECASE
)

# File extensions that are NOT domains (e.g. "shell.php", "index.html")
_FILE_EXTENSIONS = {
    'php', 'html', 'htm', 'asp', 'aspx', 'jsp', 'cgi', 'pl',
    'txt', 'log', 'xml', 'json', 'csv', 'pdf', 'doc', 'docx',
    'exe', 'dll', 'bat', 'sh', 'py', 'rb', 'js', 'ts', 'css',
    'jpg', 'jpeg', 'png', 'gif', 'svg', 'ico', 'zip', 'tar', 'gz',
}

_MIN_DOMAIN_LEN = 4


@dataclass
class IOCSet:
    ips: Set[str] = field(default_factory=set)
    domains: Set[str] = field(default_factory=set)
    hashes: Set[str] = field(default_factory=set)
    urls: Set[str] = field(default_factory=set)
    user_agents: Set[str] = field(default_factory=set)

    def merge(self, other: "IOCSet") -> None:
        self.ips.update(other.ips)
        self.domains.update(other.domains)
        self.hashes.update(other.hashes)
        self.urls.update(other.urls)
        self.user_agents.update(other.user_agents)

    def to_dict(self) -> Dict[str, List[str]]:
        return {
            "ips": sorted(self.ips),
            "domains": sorted(self.domains),
            "hashes": sorted(self.hashes),
            "urls": sorted(self.urls),
            "user_agents": sorted(self.user_agents),
        }

    @property
    def total(self) -> int:
        return len(self.ips) + len(self.domains) + len(self.hashes) + len(self.urls) + len(self.user_agents)


class IOCExtractor:
    """Extracts Indicators of Compromise from raw text."""

    def __init__(self, exclude_private: bool = True):
        self.exclude_private = exclude_private

    def extract(self, text: str) -> IOCSet:
        iocs = IOCSet()
        if not text:
            return iocs

        # URLs first (to avoid domain double-counting from URL text)
        raw_urls = _RE_URL.findall(text)
        urls = {_URL_TRAIL.sub("", u) for u in raw_urls}
        iocs.urls = urls

        # IPs
        for ip in _RE_IPV4.findall(text):
            if self.exclude_private and _PRIVATE_NETS.match(ip):
                continue
            iocs.ips.add(ip)

        # Domains (skip those already part of extracted URLs, and skip file paths)
        for domain in _RE_DOMAIN.findall(text):
            domain_lower = domain.lower()
            if len(domain_lower) < _MIN_DOMAIN_LEN:
                continue
            # skip if the TLD is actually a file extension (e.g. shell.php, index.html)
            tld = domain_lower.rsplit(".", 1)[-1]
            if tld in _FILE_EXTENSIONS:
                continue
            # skip domains that are just part of a URL we already have
            if any(domain_lower in u.lower() for u in urls):
                continue
            iocs.domains.add(domain_lower)

        # Hashes - order matters: SHA256 > SHA1 > MD5 to avoid prefix conflicts
        sha256_matches = set(_RE_SHA256.findall(text))
        sha1_matches   = {h for h in _RE_SHA1.findall(text) if h not in sha256_matches}
        md5_matches    = {h for h in _RE_MD5.findall(text) if h not in sha256_matches and h not in sha1_matches}
        iocs.hashes = sha256_matches | sha1_matches | md5_matches

        # User agents
        iocs.user_agents = set(_RE_UA.findall(text))

        return iocs

    def extract_from_lines(self, lines: List[str]) -> IOCSet:
        combined = IOCSet()
        for line in lines:
            combined.merge(self.extract(line))
        return combined
