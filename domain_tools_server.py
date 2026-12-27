#!/usr/bin/env python3
"""
Domain Tools MCP Server

A Model Context Protocol server that provides domain analysis tools including:
- WHOIS lookups
- DNS record queries
- DNS issue detection and validation

Author: Abhishek Deshpande (https://github.com/deshabhishek007)
"""

import asyncio
import functools
import json
import sys
import socket
import dns.resolver
import dns.exception
import httpx
import whois
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlsplit
from mcp import ClientSession, StdioServerParameters
from mcp.server import Server, NotificationOptions
from mcp.server.models import InitializationOptions
import mcp.server.stdio
import mcp.types as types
from pydantic import AnyUrl


def clean_domain(value: str) -> str:
    """Reduce a URL, host:port or bare domain to its hostname."""
    value = value.strip()
    if "://" not in value:
        value = "//" + value.lstrip("/")
    host = (urlsplit(value).hostname or "").rstrip(".")
    if not host or any(c.isspace() for c in host):
        raise ValueError("a domain name such as example.com is required")
    return host


def new_resolver() -> dns.resolver.Resolver:
    """Create a resolver from the system's current DNS settings.

    Made for each call, so the server can start offline and follow network changes.
    """
    resolver = dns.resolver.Resolver()
    # The default limit of 512 bytes cuts off large TXT replies, and some routers
    # don't answer the retry over TCP
    resolver.use_edns(0, 0, 1232)
    return resolver


def has_record(resolver: dns.resolver.Resolver, name: str, record_type: str, prefix: str = "") -> bool:
    """Check whether a name has a record of this type that starts with prefix."""
    try:
        answers = resolver.resolve(name, record_type)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return False
    return any(answer.to_text().strip('"').startswith(prefix) for answer in answers)


@functools.lru_cache(maxsize=1)
def rdap_servers() -> dict[str, str]:
    """Map each TLD to its RDAP server, from IANA's official list."""
    response = httpx.get("https://data.iana.org/rdap/dns.json", timeout=10)
    response.raise_for_status()
    return {tld: urls[0] for tlds, urls in response.json()["services"] for tld in tlds}


def rdap_lookup(domain: str) -> dict[str, Any]:
    """Get registration data over RDAP, using the WHOIS result's field names.

    Returns only the fields that have a value, so nothing for an unregistered
    domain or a TLD without an RDAP server.
    """
    domain = whois.extract_domain(domain).encode("idna").decode()
    server = rdap_servers().get(domain.rsplit(".", 1)[-1])
    if not server:
        return {}
    response = httpx.get(f"{server}domain/{domain}", timeout=10, follow_redirects=True)
    if response.status_code == 404:
        return {}
    response.raise_for_status()
    data = response.json()

    events = {e["eventAction"]: e.get("eventDate") for e in data.get("events", [])}
    registrar = next(
        (
            field[3]
            for entity in data.get("entities", [])
            if "registrar" in entity.get("roles", []) and "vcardArray" in entity
            for field in entity["vcardArray"][1]
            if field[0] == "fn"
        ),
        None,
    )
    fields = {
        "registrar": registrar,
        "creation_date": events.get("registration"),
        "expiration_date": events.get("expiration"),
        "updated_date": events.get("last changed"),
        "status": data.get("status"),
        "name_servers": [ns["ldhName"] for ns in data.get("nameservers", []) if "ldhName" in ns],
    }
    return {name: value for name, value in fields.items() if value}


class DomainToolsServer:
    def __init__(self):
        self.server = Server("domain-tools")
        self._setup_tools()
        
    def _setup_tools(self):
        """Set up the available tools for the MCP server."""
        
        @self.server.list_tools()
        async def handle_list_tools() -> list[types.Tool]:
            """List available domain analysis tools."""
            return [
                types.Tool(
                    name="whois_lookup",
                    description="Get WHOIS information for a domain",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "domain": {
                                "type": "string",
                                "description": "Domain name to lookup (e.g., example.com)"
                            }
                        },
                        "required": ["domain"]
                    },
                ),
                types.Tool(
                    name="dns_records",
                    description="Get DNS records for a domain",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "domain": {
                                "type": "string",
                                "description": "Domain name to query"
                            },
                            "record_types": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "DNS record types to query (A, AAAA, MX, NS, TXT, CNAME, SOA)",
                                "default": ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
                            }
                        },
                        "required": ["domain"]
                    },
                ),
                types.Tool(
                    name="dns_health_check",
                    description="Analyze DNS configuration for common issues",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "domain": {
                                "type": "string",
                                "description": "Domain name to analyze"
                            }
                        },
                        "required": ["domain"]
                    },
                ),
                types.Tool(
                    name="domain_analysis",
                    description="Comprehensive domain analysis including WHOIS, DNS, and health checks",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "domain": {
                                "type": "string",
                                "description": "Domain name to analyze completely"
                            }
                        },
                        "required": ["domain"]
                    },
                ),
            ]

        @self.server.call_tool()
        async def handle_call_tool(
            name: str, arguments: dict[str, Any] | None
        ) -> list[types.TextContent]:
            """Handle tool calls."""
            if not arguments:
                raise ValueError("Missing arguments")
                
            # The lookups block, so run them in threads to keep the server responsive
            if name == "whois_lookup":
                return await asyncio.to_thread(self._whois_lookup, arguments["domain"])
            elif name == "dns_records":
                record_types = arguments.get("record_types", ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"])
                return await asyncio.to_thread(self._dns_records, arguments["domain"], record_types)
            elif name == "dns_health_check":
                return await asyncio.to_thread(self._dns_health_check, arguments["domain"])
            elif name == "domain_analysis":
                return await asyncio.to_thread(self._domain_analysis, arguments["domain"])
            else:
                raise ValueError(f"Unknown tool: {name}")

    def _whois_lookup(self, domain: str) -> list[types.TextContent]:
        """Perform WHOIS lookup for a domain."""
        try:
            domain = clean_domain(domain)
            
            whois_error = "no data"
            try:
                w = whois.whois(domain)
            except Exception as e:
                # A "not found" error carries the registry's whole reply: keep its first line
                w = None
                whois_error = (str(e).strip() or type(e).__name__).splitlines()[0]
            
            # Format WHOIS data
            whois_data = {
                "domain": domain,
                "registrar": getattr(w, 'registrar', 'N/A'),
                "creation_date": self._format_date(getattr(w, 'creation_date', None)),
                "expiration_date": self._format_date(getattr(w, 'expiration_date', None)),
                "updated_date": self._format_date(getattr(w, 'updated_date', None)),
                "status": getattr(w, 'status', 'N/A'),
                "name_servers": getattr(w, 'name_servers', []),
                "registrant_country": getattr(w, 'country', 'N/A'),
                "registrant_org": getattr(w, 'org', 'N/A'),
            }
            
            # WHOIS has no data for some TLDs (.dev, .app) and no expiry date for
            # others (.ai), so fill the gaps from RDAP, its replacement
            if whois_data["expiration_date"] == "N/A":
                try:
                    whois_data.update(rdap_lookup(domain))
                except (httpx.HTTPError, ValueError):
                    pass
            
            if all(value in (None, "N/A", []) for key, value in whois_data.items() if key != "domain"):
                raise ValueError(f"no registration data found, it may not be registered ({whois_error})")
            
            # Calculate days until expiration
            if whois_data["expiration_date"] != "N/A":
                try:
                    exp_date = datetime.fromisoformat(whois_data["expiration_date"].replace('Z', '+00:00'))
                    if exp_date.tzinfo is None:
                        # python-whois drops the timezone from UTC dates
                        exp_date = exp_date.replace(tzinfo=timezone.utc)
                    days_until_expiry = (exp_date - datetime.now(timezone.utc)).days
                    whois_data["days_until_expiry"] = days_until_expiry
                except ValueError:
                    whois_data["days_until_expiry"] = "N/A"
            
            result = f"WHOIS Information for {domain}:\n\n"
            result += json.dumps(whois_data, indent=2, default=str)
            
            return [types.TextContent(type="text", text=result)]
            
        except Exception as e:
            raise ValueError(f"Error performing WHOIS lookup for {domain}: {str(e)}") from e

    def _dns_records(self, domain: str, record_types: list[str]) -> list[types.TextContent]:
        """Query DNS records for a domain."""
        try:
            domain = clean_domain(domain)
            
            dns_data = {"domain": domain, "records": {}}
            resolver = new_resolver()
            
            for record_type in map(str.upper, record_types):
                try:
                    answers = resolver.resolve(domain, record_type)
                    records = []
                    
                    for answer in answers:
                        if record_type == 'MX':
                            records.append(f"{answer.preference} {answer.exchange}")
                        elif record_type == 'SOA':
                            records.append(f"{answer.mname} {answer.rname} {answer.serial}")
                        elif record_type == 'TXT':
                            records.append(b"".join(answer.strings).decode("utf-8", "replace"))
                        else:
                            records.append(str(answer))
                    
                    dns_data["records"][record_type] = records
                    
                except dns.resolver.NoAnswer:
                    dns_data["records"][record_type] = []
                except dns.resolver.NXDOMAIN:
                    dns_data["records"][record_type] = ["Domain not found"]
                except Exception as e:
                    dns_data["records"][record_type] = [f"Error: {str(e)}"]
            
            result = f"DNS Records for {domain}:\n\n"
            result += json.dumps(dns_data, indent=2)
            
            return [types.TextContent(type="text", text=result)]
            
        except Exception as e:
            raise ValueError(f"Error querying DNS records for {domain}: {str(e)}") from e

    def _dns_health_check(self, domain: str) -> list[types.TextContent]:
        """Analyze DNS configuration for common issues."""
        try:
            domain = clean_domain(domain)
            
            issues = []
            warnings = []
            info = []
            resolver = new_resolver()
            
            # NS and SOA records belong to the registered domain. So does mail, unless
            # the subdomain has its own: MX and SPF records are not inherited
            zone = whois.extract_domain(domain)
            mail_domain = zone
            if zone != domain:
                try:
                    own_mail = has_record(resolver, domain, "MX") or has_record(resolver, domain, "TXT", "v=spf1")
                except Exception:
                    own_mail = True  # The mail checks below report the failure
                if own_mail:
                    mail_domain = domain
                info.append(f"{domain} is a subdomain: NS, SOA and DNSSEC results are for {zone}")
                info.append(f"Mail results are for {mail_domain}")
            
            # Check A records
            try:
                a_records = resolver.resolve(domain, 'A')
                a_count = len(a_records)
                info.append(f"Found {a_count} A record(s)")
                
                if a_count == 0:
                    issues.append("No A records found - domain may not be accessible")
                    
            except dns.resolver.NXDOMAIN:
                issues.append("Domain does not exist (NXDOMAIN)")
            except Exception as e:
                issues.append(f"Error checking A records: {str(e)}")
            
            # Check MX records
            try:
                mx_records = resolver.resolve(mail_domain, 'MX')
                mx_count = len(mx_records)
                info.append(f"Found {mx_count} MX record(s)")
                
                if mx_count == 0:
                    warnings.append("No MX records found - email may not work")
                    
            except dns.resolver.NoAnswer:
                warnings.append("No MX records configured")
            except Exception as e:
                issues.append(f"Error checking MX records: {str(e)}")
            
            # Check NS records
            try:
                ns_records = resolver.resolve(zone, 'NS')
                ns_count = len(ns_records)
                info.append(f"Found {ns_count} NS record(s)")
                
                if ns_count < 2:
                    issues.append("Less than 2 NS records - DNS redundancy is insufficient")
                elif ns_count > 13:
                    warnings.append("More than 13 NS records - may cause performance issues")
                    
            except dns.resolver.NoAnswer:
                info.append(f"{zone} has no NS records of its own - it is hosted in a parent zone")
            except Exception as e:
                issues.append(f"Error checking NS records: {str(e)}")
            
            # Check SOA record
            try:
                soa_records = resolver.resolve(zone, 'SOA')
                soa = soa_records[0]
                
                # Check refresh interval (should be reasonable)
                if soa.refresh > 86400:  # > 24 hours
                    warnings.append("SOA refresh interval is very high (>24h)")
                elif soa.refresh < 300:  # < 5 minutes
                    warnings.append("SOA refresh interval is very low (<5m)")
                    
                # Check retry interval
                if soa.retry > soa.refresh:
                    issues.append("SOA retry interval is greater than refresh interval")
                    
                info.append(f"SOA Serial: {soa.serial}")
                
            except dns.resolver.NoAnswer:
                pass  # Hosted in a parent zone, reported with the NS records
            except Exception as e:
                issues.append(f"Error checking SOA record: {str(e)}")
            
            # Check for AAAA records (IPv6)
            try:
                aaaa_records = resolver.resolve(domain, 'AAAA')
                info.append(f"Found {len(aaaa_records)} AAAA record(s) - IPv6 enabled")
            except dns.resolver.NoAnswer:
                warnings.append("No AAAA records found - IPv6 not configured")
            except Exception:
                pass
            
            # Check CNAME at apex (on a subdomain it is normal)
            try:
                if domain == zone and resolver.resolve(domain, 'CNAME'):
                    issues.append("CNAME record found at domain apex - this violates RFC standards")
            except dns.resolver.NoAnswer:
                pass  # No CNAME is good for apex
            except Exception:
                pass
            
            # Check SPF, DMARC and DNSSEC
            for label, names, record_type, prefix in (
                ("SPF", [mail_domain], "TXT", "v=spf1"),
                # A subdomain without its own DMARC record uses the registered domain's
                ("DMARC", [f"_dmarc.{mail_domain}", f"_dmarc.{zone}"], "TXT", "v=DMARC1"),
                ("DNSSEC", [zone], "DS", ""),
            ):
                try:
                    found = any(has_record(resolver, name, record_type, prefix) for name in names)
                except Exception as e:
                    warnings.append(f"Error checking {label}: {str(e)}")
                    continue
                if found:
                    info.append(f"{label} is set up")
                elif label == "DNSSEC":
                    info.append("DNSSEC is not enabled")  # Optional, and most domains go without
                else:
                    warnings.append(f"No {label} record found")
            
            # Compile results
            health_report = {
                "domain": domain,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "issues": issues,
                "warnings": warnings,
                "info": info,
                "overall_status": "CRITICAL" if issues else "WARNING" if warnings else "HEALTHY"
            }
            
            result = f"DNS Health Check for {domain}:\n\n"
            result += json.dumps(health_report, indent=2)
            
            return [types.TextContent(type="text", text=result)]
            
        except Exception as e:
            raise ValueError(f"Error performing DNS health check for {domain}: {str(e)}") from e

    def _domain_analysis(self, domain: str) -> list[types.TextContent]:
        """Perform comprehensive domain analysis."""
        try:
            domain = clean_domain(domain)
            
            # Gather all data
            try:
                whois_text = self._whois_lookup(domain)[0].text
            except ValueError as e:
                whois_text = str(e)
            dns_result = self._dns_records(domain, ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"])
            health_result = self._dns_health_check(domain)
            
            # Combine results
            analysis_report = f"""
COMPREHENSIVE DOMAIN ANALYSIS FOR: {domain}
{'='*60}

1. WHOIS INFORMATION:
{whois_text}

2. DNS RECORDS:
{dns_result[0].text}

3. DNS HEALTH CHECK:
{health_result[0].text}

Analysis completed at: {datetime.now(timezone.utc).isoformat()}
"""
            
            return [types.TextContent(type="text", text=analysis_report)]
            
        except Exception as e:
            raise ValueError(f"Error performing comprehensive analysis for {domain}: {str(e)}") from e

    def _format_date(self, date_obj) -> str:
        """Format date object to ISO string."""
        if date_obj is None:
            return "N/A"
        
        if isinstance(date_obj, list):
            date_obj = date_obj[0] if date_obj else None
            
        if date_obj is None:
            return "N/A"
            
        try:
            if isinstance(date_obj, datetime):
                return date_obj.isoformat()
            else:
                return str(date_obj)
        except:
            return "N/A"

    async def run(self):
        """Run the MCP server."""
        async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                InitializationOptions(
                    server_name="domain-tools",
                    server_version="1.0.0",
                    capabilities=self.server.get_capabilities(
                        notification_options=NotificationOptions(),
                        experimental_capabilities={},
                    ),
                ),
            )


async def main():
    """Main entry point."""
    server = DomainToolsServer()
    await server.run()


if __name__ == "__main__":
    asyncio.run(main())
