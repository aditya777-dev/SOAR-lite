import time
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional


class BaseProvider(ABC):
    """Base class for all threat intelligence providers."""

    name: str = "base"
    supported_ioc_types: tuple = ()

    def __init__(self, api_key: str, timeout: int = 10, rate_limit: float = 1.0):
        self.api_key = api_key
        self.timeout = timeout
        self.rate_limit = rate_limit
        self._last_request: float = 0.0

    def _throttle(self) -> None:
        elapsed = time.time() - self._last_request
        if elapsed < self.rate_limit:
            time.sleep(self.rate_limit - elapsed)
        self._last_request = time.time()

    @abstractmethod
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    def enrich_hash(self, hash_value: str) -> Dict[str, Any]:
        ...

    def enrich_url(self, url: str) -> Dict[str, Any]:
        return {"provider": self.name, "ioc": url, "supported": False}

    def _error_response(self, ioc: str, error: str) -> Dict[str, Any]:
        return {
            "provider": self.name,
            "ioc": ioc,
            "error": error,
            "malicious": None,
            "score": None,
        }
