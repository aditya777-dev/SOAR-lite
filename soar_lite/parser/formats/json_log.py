import json
from typing import List, Dict, Any


class JsonLogParser:
    """Parses JSON log files (one JSON object per line, or a JSON array)."""

    name = "json_log"

    def can_parse(self, text: str) -> bool:
        stripped = text.strip()
        first_line = stripped.splitlines()[0].strip() if stripped else ""
        return first_line.startswith("{") or first_line.startswith("[")

    def parse(self, text: str) -> List[Dict[str, Any]]:
        text = text.strip()
        records = []

        # Try parsing as a JSON array first
        if text.startswith("["):
            try:
                items = json.loads(text)
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict):
                            records.append(self._normalize(item))
                    return records
            except json.JSONDecodeError:
                pass

        # NDJSON / JSON Lines: one JSON object per line
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(self._normalize(obj))
            except json.JSONDecodeError:
                continue
        return records

    def _normalize(self, obj: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize various JSON log schemas to a common structure."""
        # Detect common timestamp field names
        timestamp = (obj.get("timestamp") or obj.get("@timestamp") or
                     obj.get("time") or obj.get("ts") or obj.get("date") or "")

        # Detect message field
        message = (obj.get("message") or obj.get("msg") or
                   obj.get("log") or obj.get("event") or "")

        # Detect severity/level
        level = (obj.get("level") or obj.get("severity") or
                 obj.get("log_level") or obj.get("loglevel") or "")

        # Detect source IP
        src_ip = (obj.get("src_ip") or obj.get("source_ip") or
                  obj.get("remote_addr") or obj.get("client_ip") or
                  obj.get("ip") or "")

        return {
            "format": "json",
            "timestamp": str(timestamp),
            "message": str(message) if not isinstance(message, str) else message,
            "level": str(level),
            "src_ip": str(src_ip),
            "raw_obj": obj,
            "raw": json.dumps(obj),
        }
