import json
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

from .formats.syslog import SyslogParser
from .formats.windows_event import WindowsEventParser
from .formats.apache_nginx import ApacheNginxParser
from .formats.json_log import JsonLogParser
from .extractors.ioc import IOCExtractor, IOCSet


class ParseResult:
    def __init__(self, source: str, format_name: str,
                 records: List[Dict[str, Any]], iocs: IOCSet):
        self.source = source
        self.format_name = format_name
        self.records = records
        self.iocs = iocs

    @property
    def record_count(self) -> int:
        return len(self.records)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "format": self.format_name,
            "record_count": self.record_count,
            "iocs": self.iocs.to_dict(),
        }


class LogParserEngine:
    """
    Orchestrates format detection, parsing, and IOC extraction.
    Supports syslog, Windows Event Log, Apache/Nginx access logs, JSON logs.
    """

    def __init__(self, exclude_private_ips: bool = True):
        self._parsers = [
            WindowsEventParser(),
            ApacheNginxParser(),
            SyslogParser(),
            JsonLogParser(),
        ]
        self._ioc_extractor = IOCExtractor(exclude_private=exclude_private_ips)

    def parse_file(self, path: str) -> ParseResult:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Log file not found: {path}")
        text = p.read_text(encoding="utf-8", errors="replace")
        return self.parse_text(text, source=str(p))

    def parse_text(self, text: str, source: str = "<inline>",
                   hint: Optional[str] = None) -> ParseResult:
        parser = self._detect_format(text, hint)
        if parser is None:
            # Fallback: treat every line as a raw message
            records = [{"format": "raw", "message": line, "raw": line}
                       for line in text.splitlines() if line.strip()]
            format_name = "raw"
        else:
            records = parser.parse(text)
            format_name = parser.name

        # Extract IOCs from raw text of each record
        raw_texts = [r.get("raw", r.get("message", "")) for r in records]
        iocs = self._ioc_extractor.extract_from_lines(raw_texts)

        # Also extract from any nested message fields
        for record in records:
            if "data" in record and isinstance(record["data"], dict):
                for v in record["data"].values():
                    if isinstance(v, str):
                        iocs.merge(self._ioc_extractor.extract(v))
            if "raw_obj" in record:
                obj_text = json.dumps(record["raw_obj"])
                iocs.merge(self._ioc_extractor.extract(obj_text))

        return ParseResult(source=source, format_name=format_name,
                           records=records, iocs=iocs)

    def _detect_format(self, text: str, hint: Optional[str]):
        if hint:
            for p in self._parsers:
                if p.name == hint:
                    return p
        for parser in self._parsers:
            if parser.can_parse(text):
                return parser
        return None

    def parse_multiple(self, paths: List[str]) -> List[ParseResult]:
        results = []
        for path in paths:
            try:
                results.append(self.parse_file(path))
            except FileNotFoundError as e:
                print(f"[WARNING] {e}")
        return results
