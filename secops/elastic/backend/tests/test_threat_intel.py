"""Tests for the Elastic-native threat intelligence pipeline."""

from datetime import datetime, timezone

import pytest

from app.services.threat_intel import (
    FEEDS,
    TYPE_DOMAIN,
    TYPE_FILE,
    TYPE_IPV4,
    TYPE_URL,
    FeedDefinition,
    ParsedIndicator,
    build_indicator_document,
    enabled_feeds,
    parse_domain_lines,
    parse_feodo_csv,
    parse_hash_lines,
    parse_ip_lines,
    parse_ipsum,
    parse_malwarebazaar_csv,
    parse_malwarebazaar_json,
    parse_phishtank_csv,
    parse_phishtank_json,
    parse_sslbl_csv,
    parse_threatfox_json,
    parse_url_lines,
    parse_urlhaus_csv,
)


def make_feed(**overrides) -> FeedDefinition:
    defaults = dict(
        name="Test Feed",
        url="https://example.test/feed",
        indicator_type=TYPE_URL,
        parser=parse_url_lines,
        threat_level="high",
        confidence="High",
        reference="https://example.test/",
    )
    defaults.update(overrides)
    return FeedDefinition(**defaults)


# ----------------------------------------------------------------------
# Parsers
# ----------------------------------------------------------------------


class TestParsers:
    def test_url_lines_skips_comments_and_invalid(self):
        text = "\n".join(
            [
                "# comment line",
                "https://bad.example/login",
                "not-a-url",
                "",
                "http://other.example/path?x=1",
                "ftp://ignored.example/file",
            ]
        )
        values = [item.value for item in parse_url_lines(text)]
        assert values == ["https://bad.example/login", "http://other.example/path?x=1"]

    def test_ip_lines_rejects_non_ips(self):
        text = "203.0.113.4\n# comment\nnot.an.ip\n198.51.100.7 extra-column\n999.999.999.999"
        values = [item.value for item in parse_ip_lines(text)]
        assert values == ["203.0.113.4", "198.51.100.7"]

    def test_domain_lines_captures_trailing_comment(self):
        text = "bad-domain.example # credential harvesting\nsecond.example\n1.2.3.4"
        parsed = parse_domain_lines(text)
        assert [item.value for item in parsed] == ["bad-domain.example", "second.example"]
        assert parsed[0].description == "credential harvesting"

    def test_ipsum_records_blocklist_count(self):
        parsed = parse_ipsum("203.0.113.9\t7\n198.51.100.2\t3")
        assert parsed[0].value == "203.0.113.9"
        assert parsed[0].description == "Reported by 7 blocklists"

    def test_phishtank_csv_skips_header_and_extracts_target(self):
        text = (
            "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
            "8412,https://phish.example/login,https://phishtank.org/phish_detail.php?phish_id=8412,"
            "2026-08-15 09:00:00,yes,2026-08-15 09:05:00,yes,Microsoft\n"
        )
        parsed = parse_phishtank_csv(text)
        assert len(parsed) == 1
        assert parsed[0].value == "https://phish.example/login"
        assert "Microsoft" in (parsed[0].description or "")
        assert parsed[0].reference.startswith("https://phishtank.org/")
        assert parsed[0].first_seen == datetime(2026, 8, 15, 9, 0, tzinfo=timezone.utc)
        assert "target:Microsoft" in parsed[0].tags

    def test_phishtank_json(self):
        text = """[
            {"url": "https://phish.example/a", "target": "Okta",
             "phish_detail_url": "https://phishtank.org/x", "submission_time": "2026-08-15T09:00:00Z"},
            {"url": "not-a-url", "target": "Nope"}
        ]"""
        parsed = parse_phishtank_json(text)
        assert [item.value for item in parsed] == ["https://phish.example/a"]

    def test_urlhaus_csv(self):
        text = (
            '"id","dateadded","url","url_status","last_online","threat","tags","urlhaus_link","reporter"\n'
            '"12345","2026-08-15 08:00:00","http://malware.example/payload.bin","online","",'
            '"malware_download","elf,mirai","https://urlhaus.abuse.ch/url/12345/","reporter"\n'
        )
        parsed = parse_urlhaus_csv(text)
        # The header row is not a valid URL, so it drops out on its own.
        assert len(parsed) == 1
        assert parsed[0].value == "http://malware.example/payload.bin"
        assert "malware_download" in (parsed[0].description or "")
        assert parsed[0].tags == ("elf", "mirai")

    def test_feodo_csv_handles_both_column_orders(self):
        first_seen_leading = "2026-08-15 08:00:00,203.0.113.20,443,online,2026-08-16,Dridex"
        ip_leading = "198.51.100.30,443,online,Emotet"
        parsed = parse_feodo_csv(f"# comment\n{first_seen_leading}\n{ip_leading}")
        assert [item.value for item in parsed] == ["203.0.113.20", "198.51.100.30"]
        assert "Dridex" in (parsed[0].description or "")

    def test_sslbl_csv(self):
        parsed = parse_sslbl_csv("# comment\n2026-08-15 08:00:00,203.0.113.55,443")
        assert parsed[0].value == "203.0.113.55"
        assert "443" in (parsed[0].description or "")

    def test_threatfox_json_strips_port_and_reads_malware(self):
        text = """{"query_status": "ok", "data": [
            {"ioc": "203.0.113.77:8080", "ioc_type": "ip:port", "malware_printable": "Cobalt Strike",
             "first_seen": "2026-08-15 10:00:00", "tags": ["c2"]},
            {"ioc": "bad.example", "ioc_type": "domain", "malware_printable": "Emotet"}
        ]}"""
        parsed = parse_threatfox_json(text)
        assert parsed[0].value == "203.0.113.77"
        assert "Cobalt Strike" in (parsed[0].description or "")
        assert parsed[1].value == "bad.example"

    def test_malwarebazaar_json_requires_full_sha256(self):
        text = """{"query_status": "ok", "data": [
            {"sha256_hash": "%s", "signature": "AgentTesla", "file_name": "invoice.exe"},
            {"sha256_hash": "tooshort"}
        ]}""" % ("a" * 64)
        parsed = parse_malwarebazaar_json(text)
        assert len(parsed) == 1
        assert parsed[0].value == "a" * 64

    def test_malformed_json_returns_empty_rather_than_raising(self):
        assert parse_threatfox_json("<html>rate limited</html>") == []
        assert parse_malwarebazaar_json("nonsense") == []
        assert parse_phishtank_json("nonsense") == []


# ----------------------------------------------------------------------
# ECS normalisation
# ----------------------------------------------------------------------


class TestIndicatorDocuments:
    def test_url_indicator_populates_ecs_url_fields(self):
        feed = make_feed(indicator_type=TYPE_URL)
        built = build_indicator_document(feed, ParsedIndicator(value="https://phish.example/login?a=1"))
        assert built is not None
        _, document = built

        indicator = document["threat"]["indicator"]
        assert indicator["type"] == "url"
        assert indicator["url"]["full"] == "https://phish.example/login?a=1"
        assert indicator["url"]["domain"] == "phish.example"
        assert indicator["url"]["scheme"] == "https"
        # Also set so domain-based indicator match rules catch URL feeds.
        assert indicator["domain"] == "phish.example"
        assert document["event"]["category"] == ["threat"]
        assert document["event"]["type"] == ["indicator"]

    def test_ip_indicator(self):
        feed = make_feed(indicator_type=TYPE_IPV4, parser=parse_ip_lines)
        _, document = build_indicator_document(feed, ParsedIndicator(value="203.0.113.10"))
        assert document["threat"]["indicator"]["ip"] == "203.0.113.10"

    def test_domain_indicator_lowercased(self):
        feed = make_feed(indicator_type=TYPE_DOMAIN, parser=parse_domain_lines)
        _, document = build_indicator_document(feed, ParsedIndicator(value="BAD.Example"))
        assert document["threat"]["indicator"]["domain"] == "bad.example"

    def test_file_hash_indicator_picks_hash_algorithm_by_length(self):
        feed = make_feed(indicator_type=TYPE_FILE)
        _, sha256_doc = build_indicator_document(feed, ParsedIndicator(value="b" * 64))
        _, md5_doc = build_indicator_document(feed, ParsedIndicator(value="c" * 32))
        assert sha256_doc["threat"]["indicator"]["file"]["hash"]["sha256"] == "b" * 64
        assert md5_doc["threat"]["indicator"]["file"]["hash"]["md5"] == "c" * 32

    def test_auto_type_detection(self):
        feed = make_feed(indicator_type="auto")
        cases = {
            "203.0.113.1": "ipv4-addr",
            "https://x.example/a": "url",
            "bad.example": "domain-name",
            "d" * 64: "file",
            "user@bad.example": "email-addr",
        }
        for value, expected in cases.items():
            built = build_indicator_document(feed, ParsedIndicator(value=value))
            assert built is not None, value
            assert built[1]["threat"]["indicator"]["type"] == expected

    def test_value_not_matching_declared_type_is_rejected(self):
        ip_feed = make_feed(indicator_type=TYPE_IPV4)
        assert build_indicator_document(ip_feed, ParsedIndicator(value="definitely-not-an-ip")) is None

        url_feed = make_feed(indicator_type=TYPE_URL)
        assert build_indicator_document(url_feed, ParsedIndicator(value="203.0.113.1")) is None

    def test_empty_value_is_rejected(self):
        assert build_indicator_document(make_feed(), ParsedIndicator(value="   ")) is None

    def test_document_id_is_deterministic_and_feed_scoped(self):
        feed_a = make_feed(name="Feed A")
        feed_b = make_feed(name="Feed B")
        value = ParsedIndicator(value="https://phish.example/x")

        id_a1, _ = build_indicator_document(feed_a, value)
        id_a2, _ = build_indicator_document(feed_a, value)
        id_b, _ = build_indicator_document(feed_b, value)

        # Same feed + same value must upsert, different feeds must not collide.
        assert id_a1 == id_a2
        assert id_a1 != id_b

    def test_expiry_is_set_from_max_age(self):
        feed = make_feed()
        now = datetime(2026, 8, 16, 12, 0, tzinfo=timezone.utc)
        _, document = build_indicator_document(
            feed, ParsedIndicator(value="https://x.example/a"), now=now, max_age_hours=24
        )
        assert document["secops"]["expires_at"] == datetime(2026, 8, 17, 12, 0, tzinfo=timezone.utc)

    def test_customer_id_is_carried_for_multi_tenant_use(self):
        _, document = build_indicator_document(
            make_feed(), ParsedIndicator(value="https://x.example/a"), customer_id="customer-a"
        )
        assert document["secops"]["customer_id"] == "customer-a"
        assert document["organization"]["id"] == "customer-a"

    def test_tags_include_feed_slug(self):
        feed = make_feed(name="PhishTank", tags=("phishing",))
        _, document = build_indicator_document(feed, ParsedIndicator(value="https://x.example/a"))
        assert "feed:phishtank" in document["tags"]
        assert "phishing" in document["tags"]


# ----------------------------------------------------------------------
# Feed catalogue
# ----------------------------------------------------------------------


class TestFeedCatalogue:
    def test_keyless_feeds_are_available_by_default(self, monkeypatch):
        monkeypatch.delenv("PHISHTANK_APP_KEY", raising=False)
        monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
        monkeypatch.delenv("SECOPS_TI_DISABLED_FEEDS", raising=False)

        names = {feed.name for feed in enabled_feeds()}
        assert "OpenPhish" in names
        assert "PhishTank Anonymous" in names
        # Keyed feeds stay off until a key is configured.
        assert "PhishTank" not in names
        assert "ThreatFox" not in names

    def test_phishtank_key_swaps_anonymous_for_keyed_endpoint(self, monkeypatch):
        monkeypatch.setenv("PHISHTANK_APP_KEY", "test-key")
        monkeypatch.delenv("SECOPS_TI_DISABLED_FEEDS", raising=False)

        names = {feed.name for feed in enabled_feeds()}
        assert "PhishTank" in names
        assert "PhishTank Anonymous" not in names

    def test_abusech_key_enables_threatfox_and_bazaar(self, monkeypatch):
        monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
        monkeypatch.delenv("SECOPS_TI_DISABLED_FEEDS", raising=False)

        names = {feed.name for feed in enabled_feeds()}
        assert "ThreatFox" in names
        assert "MalwareBazaar Recent" in names

    def test_disabled_feeds_env_removes_feeds(self, monkeypatch):
        monkeypatch.setenv("SECOPS_TI_DISABLED_FEEDS", "OpenPhish, Tor Exit Nodes")
        names = {feed.name for feed in enabled_feeds()}
        assert "OpenPhish" not in names
        assert "Tor Exit Nodes" not in names

    def test_keyed_feed_url_templating(self, monkeypatch):
        monkeypatch.setenv("PHISHTANK_APP_KEY", "abc123")
        feed = next(feed for feed in FEEDS if feed.name == "PhishTank")
        assert "abc123" in feed.resolved_url()

    @pytest.mark.parametrize("feed", FEEDS, ids=[feed.name for feed in FEEDS])
    def test_every_feed_declares_usable_metadata(self, feed):
        assert feed.threat_level in {"low", "medium", "high", "critical"}
        assert feed.confidence in {"Low", "Medium", "High"}
        assert feed.indicator_type in {TYPE_IPV4, TYPE_URL, TYPE_DOMAIN, TYPE_FILE, "auto"}
        assert feed.url.startswith("http")


# The MalwareBazaar CSV export pads its separators and quotes every field. The
# sample below is a trimmed copy of a real response, header comments included.
MALWAREBAZAAR_CSV = '''\
################################################################
# MalwareBazaar recent malware samples (CSV)                   #
################################################################
#
# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature"
"2026-08-17 10:03:52", "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943", "f060577086b62fa9df2ce231f2221291", "af038b12ca0d58d24556bb81b6bdb549a7420c00", "threatcat_ch", "invoice.exe", "exe", "application/x-dosexec", "AgentTesla"
"2026-08-17 09:52:30", "bc4bfc479321f0ec2785e1488ed5421ab3f540fe55f4943748e49b1e6030fdeb", "c90cfe92b30a060a62e271a8d0b9de3b", "dd7baeea71b4f30f37f5e747151bd6d7c7b0e315", "aachum", "composer.php", "exe", "application/x-dosexec", "n/a"
'''


class TestKeylessSources:
    """Feeds added so a deployment with no API keys still has full coverage."""

    def test_malwarebazaar_csv_yields_sha256_indicators(self):
        indicators = parse_malwarebazaar_csv(MALWAREBAZAAR_CSV)

        assert len(indicators) == 2
        first = indicators[0]
        assert first.value == "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943"
        assert "invoice.exe" in first.description
        assert "AgentTesla" in first.description
        assert first.reference.endswith(f"/{first.value}/")
        assert first.first_seen == datetime(2026, 8, 17, 10, 3, 52, tzinfo=timezone.utc)
        assert first.tags == ("signature:AgentTesla",)

    def test_malwarebazaar_csv_drops_the_placeholder_signature(self):
        second = parse_malwarebazaar_csv(MALWAREBAZAAR_CSV)[1]

        assert second.tags == ()
        assert "n/a" not in second.description

    def test_malwarebazaar_csv_ignores_the_comment_header(self):
        assert parse_malwarebazaar_csv("# only comments\n#\n") == []

    def test_hash_lines_accepts_md5_sha1_sha256_and_lowercases(self):
        text = "\n".join(
            [
                "# ThreatView MD5 feed",
                "0008D8B7CEB7B1CD9FA3CD596FE8AB3B",
                "af038b12ca0d58d24556bb81b6bdb549a7420c00",
                "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943",
                "not-a-hash",
                "zzz8d8b7ceb7b1cd9fa3cd596fe8ab3b",
                "1234",
            ]
        )

        values = [item.value for item in parse_hash_lines(text)]

        assert values == [
            "0008d8b7ceb7b1cd9fa3cd596fe8ab3b",
            "af038b12ca0d58d24556bb81b6bdb549a7420c00",
            "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943",
        ]

    def test_ip_lines_reject_unroutable_addresses(self):
        """ThreatView's IP list carries entries like 0.0.0.2 and 0.1.0.0.

        Indexed as indicators they match ordinary internal traffic, so they are
        dropped rather than stored.
        """
        text = "\n".join(
            ["0.0.0.2", "0.1.0.0", "10.1.2.3", "192.168.1.10", "127.0.0.1", "169.254.1.1", "224.0.0.1", "45.83.64.1"]
        )

        assert [item.value for item in parse_ip_lines(text)] == ["45.83.64.1"]

    def test_ipsum_also_rejects_unroutable_addresses(self):
        text = "10.0.0.1\t7\n45.83.64.1\t9\n"

        assert [item.value for item in parse_ipsum(text)] == ["45.83.64.1"]

    def test_file_hash_coverage_survives_without_an_abusech_key(self, monkeypatch):
        """The file indicator-match rule needs hashes even with no API keys.

        Before the keyless MalwareBazaar export and the ThreatView hash list
        were added, hashes came only from key-gated feeds, so a fresh deploy
        left that rule with nothing to match on.
        """
        monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
        monkeypatch.delenv("SECOPS_TI_DISABLED_FEEDS", raising=False)

        hash_feeds = [feed.name for feed in enabled_feeds() if feed.indicator_type == TYPE_FILE]

        assert hash_feeds, "no keyless source of file hashes"
