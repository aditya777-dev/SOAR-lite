"""Configuration management for SOAR Lite"""
import os
from typing import Dict, Any

class Config:
    """Configuration class for SOAR Lite"""
    
    # API Keys (use environment variables for security)
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
    ALIENTVAULT_API_KEY = os.getenv("ALIENTVAULT_API_KEY", "")
    
    # API Endpoints
    VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3"
    ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2"
    SHODAN_URL = "https://api.shodan.io"
    ALIENTVAULT_URL = "https://otx.alienvault.com/api/v1"
    
    # Timeout settings
    API_TIMEOUT = 10
    
    # Batch processing
    BATCH_SIZE = 100
    
    # Severity thresholds
    SEVERITY_THRESHOLDS = {
        "critical": 90,
        "high": 70,
        "medium": 40,
        "low": 1,
        "info": 0
    }
    
    # Supported log types
    SUPPORTED_LOG_TYPES = [
        "syslog",
        "windows_event",
        "apache",
        "nginx",
        "json"
    ]

def get_config() -> Config:
    """Get configuration instance"""
    return Config()
