import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

class Config:
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY  = os.getenv("ABUSEIPDB_API_KEY", "")
    SHODAN_API_KEY     = os.getenv("SHODAN_API_KEY", "")
    ALIENVAULT_OTX_API_KEY = os.getenv("ALIENVAULT_OTX_API_KEY", "")
    RATE_LIMIT_DELAY   = float(os.getenv("RATE_LIMIT_DELAY", "1.0"))
    REQUEST_TIMEOUT    = int(os.getenv("REQUEST_TIMEOUT", "10"))

    @classmethod
    def has_virustotal(cls): return bool(cls.VIRUSTOTAL_API_KEY)
    @classmethod
    def has_abuseipdb(cls): return bool(cls.ABUSEIPDB_API_KEY)
    @classmethod
    def has_shodan(cls): return bool(cls.SHODAN_API_KEY)
    @classmethod
    def has_alienvault(cls): return bool(cls.ALIENVAULT_OTX_API_KEY)
    @classmethod
    def available_providers(cls):
        p = []
        if cls.has_virustotal(): p.append("virustotal")
        if cls.has_abuseipdb():  p.append("abuseipdb")
        if cls.has_shodan():     p.append("shodan")
        if cls.has_alienvault(): p.append("alienvault")
        return p
