"""Offline tests: WHOIS, RDAP and DNS are replaced with fakes.

Run with: python -m unittest
"""

import asyncio
import json
import time
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import dns.message
import dns.resolver
import dns.rrset
import httpx
import mcp.types as types

import domain_tools_server as dts

SOA = ["ns1.x. host.x. 1 7200 900 1209600 300"]
HEALTHY = {
    ("x.com", "A"): ["192.0.2.1"],
    ("x.com", "AAAA"): ["2001:db8::1"],
    ("x.com", "MX"): ["10 a.x.", "10 b.x."],
    ("x.com", "NS"): ["a.x.", "b.x."],
    ("x.com", "SOA"): SOA,
    ("x.com", "TXT"): ['"v=spf1 " "-all"'],
    ("_dmarc.x.com", "TXT"): ['"v=DMARC1; p=reject"'],
}


class FakeResolver:
    def __init__(self, records):
        self.records = records

    def resolve(self, name, record_type):
        values = self.records.get((name, record_type))
        if values is None:
            query = dns.message.make_query(name, record_type)
            raise dns.resolver.NoAnswer(response=dns.message.make_response(query))
        return list(dns.rrset.from_text(f"{name}.", 300, "IN", record_type, *values))


def call(tool, **arguments):
    """Call a tool the way the MCP SDK does, returning its result."""
    handler = dts.DomainToolsServer().server.request_handlers[types.CallToolRequest]
    params = types.CallToolRequestParams(name=tool, arguments=arguments)
    request = types.CallToolRequest(method="tools/call", params=params)
    return asyncio.run(handler(request)).root


def data(result):
    return json.loads(result.content[0].text.split("\n\n", 1)[1])


def with_dns(records):
    return patch.object(dts, "new_resolver", lambda: FakeResolver(records))


class CleanDomain(unittest.TestCase):
    def test_reduces_input_to_the_hostname(self):
        for value in (
            "example.com", " EXAMPLE.com. ", "example.com/path", "example.com:8080",
            "//example.com", "https://user@example.com:8443/x?y=1",
        ):
            self.assertEqual(dts.clean_domain(value), "example.com", value)

    def test_rejects_input_without_a_domain(self):
        for value in ("", "  ", "https://", "not a domain"):
            with self.assertRaises(ValueError):
                dts.clean_domain(value)


class Whois(unittest.TestCase):
    def lookup(self, rdap=None, domain="example.com", **fields):
        record = SimpleNamespace(**fields)
        rdap = rdap if rdap is not None else {}
        with patch("whois.whois", return_value=record), patch.object(dts, "rdap_lookup", return_value=rdap):
            return call("whois_lookup", domain=domain)

    def test_counts_days_with_and_without_a_timezone(self):
        expiry = datetime.now(timezone.utc) + timedelta(days=100, hours=1)
        for value in (expiry, expiry.replace(tzinfo=None), [expiry.replace(tzinfo=None), expiry]):
            self.assertEqual(data(self.lookup(expiration_date=value))["days_until_expiry"], 100)

    def test_fills_missing_data_from_rdap(self):
        expiry = (datetime.now(timezone.utc) + timedelta(days=50, hours=1)).isoformat()
        result = data(self.lookup(rdap={"registrar": "R", "expiration_date": expiry}))
        self.assertEqual((result["registrar"], result["days_until_expiry"]), ("R", 50))

    def test_keeps_whois_data_when_rdap_fails(self):
        record = SimpleNamespace(status="connect")
        with patch("whois.whois", return_value=record), \
                patch.object(dts, "rdap_lookup", side_effect=httpx.ConnectError("down")):
            self.assertEqual(data(call("whois_lookup", domain="example.de"))["status"], "connect")

    def test_no_data_is_an_error_without_the_registry_small_print(self):
        with patch("whois.whois", side_effect=Exception("No match for X.\nTERMS OF USE")), \
                patch.object(dts, "rdap_lookup", return_value={}):
            result = call("whois_lookup", domain="nope.com")
        self.assertTrue(result.isError)
        self.assertIn("No match for X.", result.content[0].text)
        self.assertNotIn("TERMS", result.content[0].text)

    def test_lookups_run_at_the_same_time(self):
        def slow(domain):
            time.sleep(0.3)
            return SimpleNamespace(registrar="R", expiration_date=datetime(2030, 1, 1))

        async def three():
            handler = dts.DomainToolsServer().server.request_handlers[types.CallToolRequest]
            params = types.CallToolRequestParams(name="whois_lookup", arguments={"domain": "x.com"})
            request = types.CallToolRequest(method="tools/call", params=params)
            await handler(request)  # The first call also loads the tool list
            start = time.monotonic()
            await asyncio.gather(*(handler(request) for _ in range(3)))
            return time.monotonic() - start

        with patch("whois.whois", slow):
            self.assertLess(asyncio.run(three()), 0.7)


class Rdap(unittest.TestCase):
    def lookup(self, response, domain="www.example.dev"):
        with patch.object(dts, "rdap_servers", return_value={"dev": "https://rdap.test/"}), \
                patch("httpx.get", return_value=response) as get:
            return dts.rdap_lookup(domain), get

    def test_reads_a_response(self):
        result, get = self.lookup(httpx.Response(200, request=httpx.Request("GET", "https://rdap.test"), json={
            "status": ["active"],
            "events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "R"]]]}],
        }))
        self.assertEqual(result, {"registrar": "R", "expiration_date": "2030-01-01T00:00:00Z", "status": ["active"]})
        self.assertEqual(get.call_args.args[0], "https://rdap.test/domain/example.dev")

    def test_unknown_domain_or_tld_gives_nothing(self):
        self.assertEqual(self.lookup(httpx.Response(404))[0], {})
        self.assertEqual(self.lookup(None, domain="example.zz")[0], {})


class Dns(unittest.TestCase):
    def health(self, domain, records):
        with with_dns(records):
            return data(call("dns_health_check", domain=domain))

    def test_txt_parts_are_joined_without_quotes(self):
        with with_dns(HEALTHY):
            records = data(call("dns_records", domain="x.com", record_types=["txt"]))["records"]
        self.assertEqual(records, {"TXT": ["v=spf1 -all"]})

    def test_normal_domain_is_healthy(self):
        report = self.health("x.com", HEALTHY)
        self.assertEqual((report["overall_status"], report["issues"], report["warnings"]), ("HEALTHY", [], []))

    def test_cname_is_only_an_issue_at_the_apex(self):
        www = {("www.x.com", t): HEALTHY["x.com", t] for t in ("A", "AAAA")}
        self.assertEqual(self.health("www.x.com", HEALTHY | www | {("www.x.com", "CNAME"): ["x.com."]})["issues"], [])
        self.assertEqual(len(self.health("x.com", HEALTHY | {("x.com", "CNAME"): ["y.com."]})["issues"]), 1)

    def test_subdomain_with_its_own_mail_is_checked_itself(self):
        mail = {
            ("mail.x.com", "A"): ["192.0.2.1"],
            ("mail.x.com", "AAAA"): ["2001:db8::1"],
            ("mail.x.com", "MX"): ["10 a.x."],
            ("mail.x.com", "TXT"): ['"v=spf1 -all"'],
        }
        no_mail = {key: value for key, value in HEALTHY.items() if key[1] not in ("MX", "TXT")}
        # Its own records count, even when the registered domain has none
        self.assertEqual(self.health("mail.x.com", no_mail | mail)["warnings"], ["No DMARC record found"])
        # DMARC is inherited from the registered domain
        self.assertEqual(self.health("mail.x.com", HEALTHY | mail)["warnings"], [])
        # SPF is not, so a gap must not be hidden by the registered domain's record
        del mail["mail.x.com", "TXT"]
        self.assertEqual(self.health("mail.x.com", HEALTHY | mail)["warnings"], ["No SPF record found"])

    def test_host_inside_a_shared_zone_is_not_critical(self):
        self.assertEqual(self.health("me.github.io", {("me.github.io", "A"): ["192.0.2.1"]})["issues"], [])

    def test_missing_spf_and_dmarc_are_warnings(self):
        records = {key: value for key, value in HEALTHY.items() if key[1] != "TXT"}
        self.assertEqual(self.health("x.com", records)["warnings"], ["No SPF record found", "No DMARC record found"])

    def test_starts_offline_and_reports_the_failure(self):
        with patch("dns.resolver.Resolver", side_effect=dns.resolver.NoResolverConfiguration):
            self.assertTrue(call("dns_records", domain="x.com").isError)

    def test_analysis_keeps_dns_results_when_whois_fails(self):
        with with_dns(HEALTHY), patch("whois.whois", side_effect=OSError("refused")), \
                patch.object(dts, "rdap_lookup", return_value={}):
            result = call("domain_analysis", domain="x.com")
        self.assertFalse(result.isError)
        self.assertIn("refused", result.content[0].text)
        self.assertIn("v=spf1 -all", result.content[0].text)


if __name__ == "__main__":
    unittest.main()
