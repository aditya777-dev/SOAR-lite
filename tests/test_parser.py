"""Tests for the log parser engine and individual format parsers."""
import pytest
from pathlib import Path

SAMPLE_DIR = Path(__file__).parent / "sample_logs"


class TestSyslogParser:
    def test_parses_rfc3164(self):
        from soar_lite.parser.formats.syslog import SyslogParser
        p = SyslogParser()
        text = '<13>Jan 15 08:00:01 webserver01 sshd[1234]: Failed password for invalid user admin from 45.33.32.156 port 55123 ssh2'
        assert p.can_parse(text)
        records = p.parse(text)
        assert len(records) == 1
        r = records[0]
        assert r["format"] == "syslog3164"
        assert r["hostname"] == "webserver01"
        assert r["process"] == "sshd"
        assert r["pid"] == "1234"
        assert "Failed password" in r["message"]

    def test_parses_rfc5424(self):
        from soar_lite.parser.formats.syslog import SyslogParser
        p = SyslogParser()
        text = '<165>1 2023-01-15T08:00:01Z myhostname sshd 1234 - - Failed password from 8.8.8.8'
        assert p.can_parse(text)
        records = p.parse(text)
        assert len(records) == 1
        assert records[0]["format"] == "syslog5424"

    def test_severity_mapping(self):
        from soar_lite.parser.formats.syslog import SyslogParser
        p = SyslogParser()
        # Priority 13 = facility 1, severity 5 (Notice) -> actually 13 = 8*1 + 5 = notice? no
        # 13 >> 3 = 1 (facility user), 13 & 7 = 5 (Notice)
        text = '<13>Jan 15 08:00:01 host proc: message'
        records = p.parse(text)
        assert records[0]["severity"] == "Notice"

    def test_parses_sample_file(self):
        from soar_lite.parser.formats.syslog import SyslogParser
        p = SyslogParser()
        text = (SAMPLE_DIR / "sample.syslog").read_text(encoding="utf-8")
        records = p.parse(text)
        assert len(records) >= 5

    def test_does_not_parse_apache(self):
        from soar_lite.parser.formats.syslog import SyslogParser
        p = SyslogParser()
        apache_line = '198.51.100.5 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 1024'
        assert not p.can_parse(apache_line)

    def test_multiline(self):
        from soar_lite.parser.formats.syslog import SyslogParser
        p = SyslogParser()
        text = '\n'.join([
            '<13>Jan 15 08:00:01 host sshd[1]: Failed password',
            '<14>Jan 15 08:00:02 host sshd[2]: Accepted password',
            '',
            '<13>Jan 15 08:00:03 host sudo[3]: sudo command',
        ])
        records = p.parse(text)
        assert len(records) == 3


class TestApacheNginxParser:
    def test_parses_combined_log(self):
        from soar_lite.parser.formats.apache_nginx import ApacheNginxParser
        p = ApacheNginxParser()
        line = '198.51.100.5 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
        assert p.can_parse(line)
        records = p.parse(line)
        assert len(records) == 1
        r = records[0]
        assert r["remote_addr"] == "198.51.100.5"
        assert r["method"] == "GET"
        assert r["status"] == 200
        assert r["user_agent"] == "Mozilla/5.0"

    def test_parses_sample_file(self):
        from soar_lite.parser.formats.apache_nginx import ApacheNginxParser
        p = ApacheNginxParser()
        text = (SAMPLE_DIR / "sample_apache.log").read_text(encoding="utf-8")
        assert p.can_parse(text)
        records = p.parse(text)
        assert len(records) >= 5

    def test_skips_comments(self):
        from soar_lite.parser.formats.apache_nginx import ApacheNginxParser
        p = ApacheNginxParser()
        text = '# comment\n198.51.100.5 - - [10/Oct/2023:13:55:36 -0700] "GET / HTTP/1.1" 200 100'
        records = p.parse(text)
        assert len(records) == 1

    def test_status_label(self):
        from soar_lite.parser.formats.apache_nginx import ApacheNginxParser
        p = ApacheNginxParser()
        line = '1.2.3.4 - - [01/Jan/2023:00:00:00 +0000] "GET / HTTP/1.1" 404 100'
        records = p.parse(line)
        assert records[0]["status_label"] == "Client Error"

    def test_parses_nginx_error(self):
        from soar_lite.parser.formats.apache_nginx import ApacheNginxParser
        p = ApacheNginxParser()
        line = '2023/10/10 14:01:00 [error] 1234#5678: something went wrong with 45.33.32.156'
        assert p.can_parse(line)
        records = p.parse(line)
        assert len(records) == 1
        assert records[0]["format"] == "nginx_error"
        assert records[0]["level"] == "error"


class TestWindowsEventParser:
    def test_parses_xml(self):
        from soar_lite.parser.formats.windows_event import WindowsEventParser
        p = WindowsEventParser()
        text = (SAMPLE_DIR / "sample_windows.xml").read_text(encoding="utf-8")
        assert p.can_parse(text)
        records = p.parse(text)
        assert len(records) >= 3

    def test_event_id_4625_description(self):
        from soar_lite.parser.formats.windows_event import WindowsEventParser
        p = WindowsEventParser()
        text = (SAMPLE_DIR / "sample_windows.xml").read_text(encoding="utf-8")
        records = p.parse(text)
        event_ids = {r["event_id"] for r in records}
        assert 4625 in event_ids
        failed_logon = next(r for r in records if r["event_id"] == 4625)
        assert failed_logon["event_description"] == "Failed Logon"

    def test_extracts_ip_from_event_data(self):
        from soar_lite.parser.formats.windows_event import WindowsEventParser
        p = WindowsEventParser()
        text = (SAMPLE_DIR / "sample_windows.xml").read_text(encoding="utf-8")
        records = p.parse(text)
        failed_logon = next(r for r in records if r["event_id"] == 4625)
        assert failed_logon["data"].get("IpAddress") == "45.33.32.156"

    def test_event_4688(self):
        from soar_lite.parser.formats.windows_event import WindowsEventParser
        p = WindowsEventParser()
        text = (SAMPLE_DIR / "sample_windows.xml").read_text(encoding="utf-8")
        records = p.parse(text)
        proc_events = [r for r in records if r["event_id"] == 4688]
        assert len(proc_events) >= 1

    def test_can_parse_detection(self):
        from soar_lite.parser.formats.windows_event import WindowsEventParser
        p = WindowsEventParser()
        assert p.can_parse('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">')
        assert not p.can_parse('198.51.100.5 - - [10/Oct/2023] "GET / HTTP/1.1" 200 100')


class TestJsonLogParser:
    def test_parses_ndjson(self):
        from soar_lite.parser.formats.json_log import JsonLogParser
        p = JsonLogParser()
        text = (SAMPLE_DIR / "sample.json").read_text(encoding="utf-8")
        assert p.can_parse(text)
        records = p.parse(text)
        assert len(records) >= 5

    def test_normalizes_timestamp_fields(self):
        from soar_lite.parser.formats.json_log import JsonLogParser
        p = JsonLogParser()
        text = '{"@timestamp": "2023-01-01T00:00:00Z", "message": "test"}'
        records = p.parse(text)
        assert records[0]["timestamp"] == "2023-01-01T00:00:00Z"

    def test_parses_json_array(self):
        from soar_lite.parser.formats.json_log import JsonLogParser
        p = JsonLogParser()
        text = '[{"message": "a", "level": "info"}, {"message": "b", "level": "warn"}]'
        records = p.parse(text)
        assert len(records) == 2

    def test_extracts_src_ip(self):
        from soar_lite.parser.formats.json_log import JsonLogParser
        p = JsonLogParser()
        text = '{"src_ip": "45.33.32.156", "message": "attack"}'
        records = p.parse(text)
        assert records[0]["src_ip"] == "45.33.32.156"

    def test_can_parse_detection(self):
        from soar_lite.parser.formats.json_log import JsonLogParser
        p = JsonLogParser()
        assert p.can_parse('{"key": "value"}')
        assert not p.can_parse('Jan 15 sshd: failed')

    def test_skips_invalid_json_lines(self):
        from soar_lite.parser.formats.json_log import JsonLogParser
        p = JsonLogParser()
        text = '{"valid": true}\nNOT JSON\n{"also": "valid"}'
        records = p.parse(text)
        assert len(records) == 2


class TestLogParserEngine:
    def test_auto_detects_syslog(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample.syslog"))
        assert result.format_name == "syslog"
        assert result.record_count >= 5

    def test_auto_detects_apache(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample_apache.log"))
        assert result.format_name == "apache_nginx"

    def test_auto_detects_windows_xml(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample_windows.xml"))
        assert result.format_name == "windows_event"

    def test_auto_detects_json(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample.json"))
        assert result.format_name == "json_log"

    def test_extracts_iocs_from_syslog(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample.syslog"))
        assert len(result.iocs.ips) > 0

    def test_extracts_iocs_from_apache(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample_apache.log"))
        assert "45.33.32.156" in result.iocs.ips

    def test_raises_on_missing_file(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        with pytest.raises(FileNotFoundError):
            engine.parse_file("/nonexistent/path/file.log")

    def test_parse_multiple(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        results = engine.parse_multiple([
            str(SAMPLE_DIR / "sample.syslog"),
            str(SAMPLE_DIR / "sample_apache.log"),
            str(SAMPLE_DIR / "sample.json"),
        ])
        assert len(results) == 3

    def test_parse_text_inline(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        text = '<13>Jan 15 08:00:01 host sshd[1]: attack from 8.8.4.4'
        result = engine.parse_text(text, source="inline_test")
        assert result.format_name == "syslog"
        assert "8.8.4.4" in result.iocs.ips

    def test_result_to_dict(self):
        from soar_lite.parser.engine import LogParserEngine
        engine = LogParserEngine()
        result = engine.parse_file(str(SAMPLE_DIR / "sample_apache.log"))
        d = result.to_dict()
        assert "source" in d
        assert "format" in d
        assert "iocs" in d
        assert "ips" in d["iocs"]
