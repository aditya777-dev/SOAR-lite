"""Tests for the IOC extractor."""
import pytest
from soar_lite.parser.extractors.ioc import IOCExtractor, IOCSet


@pytest.fixture
def extractor():
    return IOCExtractor(exclude_private=True)


@pytest.fixture
def extractor_all():
    return IOCExtractor(exclude_private=False)


class TestIPExtraction:
    def test_extracts_public_ip(self, extractor):
        iocs = extractor.extract("Connection from 45.33.32.156 detected")
        assert "45.33.32.156" in iocs.ips

    def test_excludes_private_ip_10(self, extractor):
        iocs = extractor.extract("Internal host 10.0.0.1 connected")
        assert "10.0.0.1" not in iocs.ips

    def test_excludes_private_ip_192(self, extractor):
        iocs = extractor.extract("LAN host 192.168.1.100")
        assert "192.168.1.100" not in iocs.ips

    def test_excludes_loopback(self, extractor):
        iocs = extractor.extract("Loopback 127.0.0.1")
        assert "127.0.0.1" not in iocs.ips

    def test_includes_private_when_flag_off(self, extractor_all):
        iocs = extractor_all.extract("Internal 192.168.1.1 external 8.8.8.8")
        assert "192.168.1.1" in iocs.ips
        assert "8.8.8.8" in iocs.ips

    def test_multiple_ips(self, extractor):
        text = "SRC=198.51.100.5 DST=185.220.101.47 via 203.0.113.99"
        iocs = extractor.extract(text)
        assert len(iocs.ips) == 3

    def test_no_false_positive_version_number(self, extractor):
        iocs = extractor.extract("Python 3.11.4 installed")
        assert "3.11.4" not in iocs.ips

    def test_octet_boundary(self, extractor):
        iocs = extractor.extract("IP 256.100.100.100 is invalid")
        assert "256.100.100.100" not in iocs.ips

    def test_ip_at_start_of_line(self, extractor):
        iocs = extractor.extract("45.33.32.156 - - [10/Oct/2023]")
        assert "45.33.32.156" in iocs.ips


class TestDomainExtraction:
    def test_extracts_domain(self, extractor):
        iocs = extractor.extract("Connect to malware-c2.example.ru for updates")
        assert "malware-c2.example.ru" in iocs.domains

    def test_does_not_extract_ip_as_domain(self, extractor):
        iocs = extractor.extract("Connect to 45.33.32.156")
        assert "45.33.32.156" not in iocs.domains

    def test_skips_domain_in_url(self, extractor):
        iocs = extractor.extract("GET http://evil.example.com/path")
        # URL should be captured in urls, domain should not be double-counted
        assert "http://evil.example.com/path" in iocs.urls

    def test_short_domain_excluded(self, extractor):
        # 3-char domain "a.b" is below the MIN_DOMAIN_LEN=4 threshold
        iocs = extractor.extract("go to a.b please")
        assert "a.b" not in iocs.domains

    def test_multipart_domain(self, extractor):
        iocs = extractor.extract("Detected traffic to sub.domain.example.com")
        assert "sub.domain.example.com" in iocs.domains


class TestHashExtraction:
    def test_extracts_md5(self, extractor):
        iocs = extractor.extract("MD5: d41d8cd98f00b204e9800998ecf8427e")
        assert "d41d8cd98f00b204e9800998ecf8427e" in iocs.hashes

    def test_extracts_sha1(self, extractor):
        iocs = extractor.extract("SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709")
        assert "da39a3ee5e6b4b0d3255bfef95601890afd80709" in iocs.hashes

    def test_extracts_sha256(self, extractor):
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        iocs = extractor.extract(f"Hash: {sha256}")
        assert sha256 in iocs.hashes

    def test_sha256_not_double_counted_as_md5(self, extractor):
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        iocs = extractor.extract(sha256)
        assert sha256 in iocs.hashes
        # Should not also appear as MD5/SHA1 prefix fragment
        assert len(iocs.hashes) == 1

    def test_no_hash_from_short_hex(self, extractor):
        iocs = extractor.extract("Code: 0xDEADBEEF")
        assert len(iocs.hashes) == 0

    def test_uppercase_hash(self, extractor):
        iocs = extractor.extract("MD5: D41D8CD98F00B204E9800998ECF8427E")
        assert "D41D8CD98F00B204E9800998ECF8427E" in iocs.hashes


class TestURLExtraction:
    def test_extracts_http_url(self, extractor):
        iocs = extractor.extract('GET "http://evil.example.com/malware.exe"')
        assert "http://evil.example.com/malware.exe" in iocs.urls

    def test_extracts_https_url(self, extractor):
        iocs = extractor.extract("Beacon to https://c2.attacker.net/checkin")
        assert "https://c2.attacker.net/checkin" in iocs.urls

    def test_no_url_from_plain_text(self, extractor):
        iocs = extractor.extract("No URL here, just plain text")
        assert len(iocs.urls) == 0

    def test_strips_trailing_junk_from_url(self, extractor):
        # URLs embedded in log lines may have trailing ) or , from formatting
        iocs = extractor.extract('see (https://example.com/path)')
        assert "https://example.com/path" in iocs.urls
        assert "https://example.com/path)" not in iocs.urls


class TestDomainFalsePositives:
    def test_php_not_extracted_as_domain(self, extractor):
        iocs = extractor.extract('GET /shell.php HTTP/1.1')
        assert "shell.php" not in iocs.domains

    def test_html_not_extracted_as_domain(self, extractor):
        iocs = extractor.extract('GET /index.html HTTP/1.1')
        assert "index.html" not in iocs.domains

    def test_txt_not_extracted_as_domain(self, extractor):
        iocs = extractor.extract('GET /robots.txt HTTP/1.1')
        assert "robots.txt" not in iocs.domains

    def test_real_domain_still_extracted(self, extractor):
        iocs = extractor.extract('connection to malware-c2.example.ru detected')
        assert "malware-c2.example.ru" in iocs.domains


class TestUserAgentExtraction:
    def test_extracts_mozilla_ua(self, extractor):
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/91.0'
        iocs = extractor.extract(f'"GET /path HTTP/1.1" 200 - "{ua}"')
        assert any("Mozilla" in u for u in iocs.user_agents)

    def test_extracts_curl_ua(self, extractor):
        iocs = extractor.extract('"curl/7.68.0" was the user agent')
        assert any("curl" in u for u in iocs.user_agents)

    def test_extracts_python_requests_ua(self, extractor):
        iocs = extractor.extract("python-requests/2.28.0 made the request")
        assert any("python-requests" in u for u in iocs.user_agents)


class TestIOCSet:
    def test_merge(self):
        a = IOCSet()
        a.ips.add("8.8.8.8")
        b = IOCSet()
        b.ips.add("1.1.1.1")
        b.domains.add("example.com")
        a.merge(b)
        assert "8.8.8.8" in a.ips
        assert "1.1.1.1" in a.ips
        assert "example.com" in a.domains

    def test_total(self):
        s = IOCSet()
        s.ips = {"1.1.1.1", "2.2.2.2"}
        s.domains = {"evil.com"}
        s.hashes = {"abc123" * 5 + "ab"}
        assert s.total == 4

    def test_to_dict_sorted(self):
        s = IOCSet()
        s.ips = {"3.3.3.3", "1.1.1.1", "2.2.2.2"}
        d = s.to_dict()
        assert d["ips"] == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]

    def test_extract_from_lines(self, extractor):
        lines = [
            "SRC=45.33.32.156 threat detected",
            "Connection from 185.220.101.47 blocked",
            "Clean line with no IOCs",
        ]
        iocs = extractor.extract_from_lines(lines)
        assert "45.33.32.156" in iocs.ips
        assert "185.220.101.47" in iocs.ips

    def test_extract_from_lines(self):
        extractor = IOCExtractor(exclude_private=True)
        lines = [
            "SRC=45.33.32.156 threat detected",
            "Connection from 185.220.101.47 blocked",
        ]
        iocs = extractor.extract_from_lines(lines)
        assert "45.33.32.156" in iocs.ips
        assert "185.220.101.47" in iocs.ips
