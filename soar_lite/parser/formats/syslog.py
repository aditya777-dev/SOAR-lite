import re
from datetime import datetime
from typing import List, Dict, Any, Optional

# RFC 3164 syslog pattern
_SYSLOG_PATTERN = re.compile(
    r'^(?P<priority><\d+>)?'
    r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s*'
    r'(?P<message>.*)$'
)

# RFC 5424 syslog pattern  
_SYSLOG5424_PATTERN = re.compile(
    r'^<(?P<priority>\d+)>'
    r'(?P<version>\d+)\s+'
    r'(?P<timestamp>\S+)\s+'
    r'(?P<hostname>\S+)\s+'
    r'(?P<appname>\S+)\s+'
    r'(?P<procid>\S+)\s+'
    r'(?P<msgid>\S+)\s+'
    r'(?P<structured_data>\S+)\s*'
    r'(?P<message>.*)$'
)

_SEVERITY_MAP = {
    0: "Emergency", 1: "Alert", 2: "Critical", 3: "Error",
    4: "Warning",  5: "Notice", 6: "Informational", 7: "Debug"
}


class SyslogParser:
    """Parses RFC 3164 and RFC 5424 syslog format."""

    name = "syslog"

    def can_parse(self, text: str) -> bool:
        for line in text.splitlines()[:5]:
            line = line.strip()
            if _SYSLOG_PATTERN.match(line) or _SYSLOG5424_PATTERN.match(line):
                return True
            if re.match(r'^<\d+>', line):
                return True
        return False

    def parse(self, text: str) -> List[Dict[str, Any]]:
        records = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            record = self._parse_line(line)
            if record:
                records.append(record)
        return records

    def _parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        m = _SYSLOG5424_PATTERN.match(line)
        if m:
            priority = int(m.group("priority"))
            facility = priority >> 3
            severity = priority & 0x7
            return {
                "format": "syslog5424",
                "timestamp": m.group("timestamp"),
                "hostname": m.group("hostname"),
                "process": m.group("appname"),
                "pid": m.group("procid") if m.group("procid") != "-" else None,
                "severity": _SEVERITY_MAP.get(severity, str(severity)),
                "facility": facility,
                "message": m.group("message"),
                "raw": line,
            }

        m = _SYSLOG_PATTERN.match(line)
        if m:
            priority_str = m.group("priority")
            severity = None
            facility = None
            if priority_str:
                priority = int(priority_str.strip("<>"))
                facility = priority >> 3
                severity = _SEVERITY_MAP.get(priority & 0x7, "Unknown")
            return {
                "format": "syslog3164",
                "timestamp": m.group("timestamp"),
                "hostname": m.group("hostname"),
                "process": m.group("process"),
                "pid": m.group("pid"),
                "severity": severity,
                "facility": facility,
                "message": m.group("message"),
                "raw": line,
            }
        return None
