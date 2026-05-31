import re
from typing import List, Dict, Any, Optional

# Combined Log Format (Apache/Nginx default)
# 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://referer" "Mozilla/..."
_COMBINED_PATTERN = re.compile(
    r'^(?P<remote_addr>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<auth_user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<request_uri>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes_sent>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# Nginx error log: YYYY/MM/DD HH:MM:SS [level] pid#tid: ...
_NGINX_ERROR_PATTERN = re.compile(
    r'^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'\[(?P<level>\w+)\]\s+'
    r'(?P<pid>\d+)#(?P<tid>\d+):\s+'
    r'(?P<message>.*)'
)

# Apache error log: [Day Mon DD HH:MM:SS.usec YYYY] [module:level] ...
_APACHE_ERROR_PATTERN = re.compile(
    r'^\[(?P<timestamp>[^\]]+)\]\s+'
    r'\[(?P<module_level>[^\]]+)\]\s+'
    r'(?:\[pid\s+(?P<pid>\d+)[^\]]*\]\s+)?'
    r'(?:(?P<client>client\s+\S+)\s+)?'
    r'(?P<message>.*)'
)

_HTTP_STATUS_LABELS = {
    "1": "Informational", "2": "Success", "3": "Redirection",
    "4": "Client Error",  "5": "Server Error"
}


class ApacheNginxParser:
    """Parses Apache Combined/Common log format and Nginx access/error logs."""

    name = "apache_nginx"

    def can_parse(self, text: str) -> bool:
        for line in text.splitlines()[:10]:
            line = line.strip()
            if _COMBINED_PATTERN.match(line):
                return True
            if _NGINX_ERROR_PATTERN.match(line):
                return True
            if _APACHE_ERROR_PATTERN.match(line):
                return True
        return False

    def parse(self, text: str) -> List[Dict[str, Any]]:
        records = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rec = self._parse_line(line)
            if rec:
                records.append(rec)
        return records

    def _parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        m = _COMBINED_PATTERN.match(line)
        if m:
            status = m.group("status")
            bytes_sent = m.group("bytes_sent")
            return {
                "format": "apache_combined",
                "remote_addr": m.group("remote_addr"),
                "timestamp": m.group("time"),
                "method": m.group("method"),
                "request_uri": m.group("request_uri"),
                "protocol": m.group("protocol"),
                "status": int(status),
                "status_label": _HTTP_STATUS_LABELS.get(status[0], "Unknown"),
                "bytes_sent": int(bytes_sent) if bytes_sent.isdigit() else 0,
                "referer": m.group("referer") or "",
                "user_agent": m.group("user_agent") or "",
                "message": f'{m.group("method")} {m.group("request_uri")} -> {status}',
                "raw": line,
            }

        m = _NGINX_ERROR_PATTERN.match(line)
        if m:
            return {
                "format": "nginx_error",
                "timestamp": m.group("timestamp"),
                "level": m.group("level"),
                "pid": m.group("pid"),
                "message": m.group("message"),
                "raw": line,
            }

        m = _APACHE_ERROR_PATTERN.match(line)
        if m:
            return {
                "format": "apache_error",
                "timestamp": m.group("timestamp"),
                "level": m.group("module_level"),
                "pid": m.group("pid"),
                "message": m.group("message"),
                "raw": line,
            }
        return None
