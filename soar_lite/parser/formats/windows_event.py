import re
import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Optional

# Windows Security Event IDs of interest
SECURITY_EVENT_IDS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4634: "Logoff",
    4648: "Explicit Credential Logon",
    4656: "Object Handle Requested",
    4663: "Object Access Attempt",
    4688: "New Process Created",
    4698: "Scheduled Task Created",
    4720: "User Account Created",
    4722: "User Account Enabled",
    4723: "Password Change Attempt",
    4724: "Password Reset",
    4726: "User Account Deleted",
    4728: "Member Added to Security Group",
    4732: "Member Added to Local Group",
    4740: "Account Locked Out",
    4768: "Kerberos TGT Requested",
    4769: "Kerberos Service Ticket Requested",
    4771: "Kerberos Pre-auth Failed",
    4776: "NTLM Authentication",
    4798: "User Local Group Enumeration",
    4799: "Security Group Enumeration",
    7045: "New Service Installed",
}

_NS = {"w": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Flat text pattern (e.g. from wevtutil /f:text)
_TEXT_EVENT_PATTERN = re.compile(
    r'(?:Event ID|EventID)[:\s]+(?P<event_id>\d+).*?'
    r'(?:TimeCreated|Date)[:\s]+(?P<timestamp>[^\n]+)',
    re.DOTALL | re.IGNORECASE
)


class WindowsEventParser:
    """Parses Windows Event Log XML or text-exported format."""

    name = "windows_event"

    def can_parse(self, text: str) -> bool:
        stripped = text.strip()
        return ("<Event " in stripped or "<Events>" in stripped or
                bool(re.search(r'EventID|Event ID', stripped[:500], re.IGNORECASE)))

    def parse(self, text: str) -> List[Dict[str, Any]]:
        text = text.strip()
        if "<Event " in text or "<Events>" in text:
            return self._parse_xml(text)
        return self._parse_text(text)

    def _parse_xml(self, text: str) -> List[Dict[str, Any]]:
        records = []
        # Wrap in root if multiple <Event> elements without enclosing tag
        if not text.startswith("<Events>") and text.count("<Event ") > 1:
            text = f"<Events>{text}</Events>"
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return []

        events = root.findall(".//w:Event", _NS) or root.findall(".//Event")
        for event in events:
            rec = self._parse_event_element(event)
            if rec:
                records.append(rec)
        return records

    def _parse_event_element(self, event: ET.Element) -> Optional[Dict[str, Any]]:
        def find(path):
            el = event.find(path, _NS)
            return el.text if el is not None else None

        def find_attr(path, attr):
            el = event.find(path, _NS)
            return el.get(attr) if el is not None else None

        event_id_str = find("w:System/w:EventID") or find(".//EventID")
        if not event_id_str:
            return None
        try:
            event_id = int(event_id_str.strip())
        except ValueError:
            return None

        timestamp = find_attr("w:System/w:TimeCreated", "SystemTime") or \
                    find(".//TimeCreated[@SystemTime]") or ""

        computer = find("w:System/w:Computer") or find(".//Computer") or ""
        channel = find("w:System/w:Channel") or find(".//Channel") or ""
        level = find("w:System/w:Level") or find(".//Level") or ""

        # Extract EventData key-value pairs
        data = {}
        for data_el in event.findall(".//w:EventData/w:Data", _NS) or \
                        event.findall(".//EventData/Data"):
            name = data_el.get("Name", "")
            value = data_el.text or ""
            if name:
                data[name] = value

        return {
            "format": "windows_event",
            "event_id": event_id,
            "event_description": SECURITY_EVENT_IDS.get(event_id, "Unknown"),
            "timestamp": timestamp,
            "computer": computer,
            "channel": channel,
            "level": level,
            "data": data,
            "raw": ET.tostring(event, encoding="unicode"),
        }

    def _parse_text(self, text: str) -> List[Dict[str, Any]]:
        records = []
        # Split on event boundaries
        blocks = re.split(r'\n(?=(?:Log Name|Source|Event ID|EventID)\s*:)', text, flags=re.IGNORECASE)
        for block in blocks:
            if not block.strip():
                continue
            rec = self._parse_text_block(block)
            if rec:
                records.append(rec)
        return records

    def _parse_text_block(self, block: str) -> Optional[Dict[str, Any]]:
        def extract(pattern):
            m = re.search(pattern, block, re.IGNORECASE)
            return m.group(1).strip() if m else ""

        event_id_str = extract(r'(?:Event ID|EventID)\s*:\s*(\d+)')
        if not event_id_str:
            return None
        event_id = int(event_id_str)

        return {
            "format": "windows_event_text",
            "event_id": event_id,
            "event_description": SECURITY_EVENT_IDS.get(event_id, "Unknown"),
            "timestamp": extract(r'Date and Time\s*:\s*(.+)'),
            "computer": extract(r'Computer\s*:\s*(\S+)'),
            "channel": extract(r'Log Name\s*:\s*(.+)'),
            "level": extract(r'Level\s*:\s*(\w+)'),
            "data": {},
            "raw": block,
        }
