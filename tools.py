import os, subprocess, ssl
import requests
import socket
from typing import List
from langchain.tools import tool
from dotenv import load_dotenv
from tool_models.toolResult import ToolResult


load_dotenv()


def run_command(command: List[str]) -> str:
    """
    Execute external command safely.
    """

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=300
    )

    return result.stdout


@tool
def subfinder(target: str) -> ToolResult:
    """
    Perform passive subdomain enumeration using multiple
    OSINT sources.

    Purpose:
    - Discover externally visible assets belonging to
      a target organization.
    - Expand attack surface visibility.

    Use when:
    - Starting reconnaissance.
    - Identifying web applications.
    - Searching for development, staging, API, VPN,
      or administrative endpoints.

    Accepts:
    - Root domain

    Returns:
    - Subdomains
    - Hostnames

    Investigation hints:
    - Run before technology fingerprinting.
    - Run before Shodan searches.
    - Run before SpiderFoot enrichment.
    - Newly discovered hosts should be added to the
      investigation state.
    """

    try:

        output = run_command([
            "subfinder",
            "-d",
            target,
            "-silent"
        ])

        subdomains = [
            x.strip()
            for x in output.splitlines()
            if x.strip()
        ]

        return ToolResult(
            tool="subfinder",
            status="success",
            target=target,
            summary=f"Found {len(subdomains)} subdomains",
            subdomains = subdomains
        )

    except Exception as e:

        return ToolResult(
            tool="subfinder",
            status="error",
            target=target,
            summary=str(e)
        )


@tool
def SSLcertLookup(target: str, port: int = 443) -> ToolResult:
    """
    Query Certificate Transparency (CT) logs to discover
    subdomains and historical certificates associated with
    a target domain.

    Purpose:
    - Discover subdomains that may not be found through
      traditional DNS enumeration.
    - Identify historical infrastructure.
    - Find development, staging, and forgotten assets.

    Use when:
    - Beginning reconnaissance on a new domain.
    - Mapping attack surface.
    - Looking for additional hosts.
    - Other subdomain enumeration tools return few results.

    Accepts:
    - Root domain

    Returns:
    - Subdomains
    - Hostnames
    - Certificate metadata
    - Historical infrastructure indicators

    Investigation hints:
    - Use early in an investigation.
    - Results can be supplied to Censys deeper analysis.
    """

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=target) as s:
            s.settimeout(5)
            s.connect((target, port))
            cert = s.getpeercert()

        cert_info = {
            "subject": dict(x[0] for x in cert["subject"]),
            "issuer": dict(x[0] for x in cert["issuer"]),
            "valid_from": cert["notBefore"],
            "valid_until": cert["notAfter"],
            "san": [v for _, v in cert.get("subjectAltNames", [])],
            "serial": cert["serialNumber"],
            "version": cert.get("version"),
        }

        return ToolResult(
                tool="SSLcertLookup",
                status="success",
                target=target,
                summary=f"Found {len(cert)} subdomains",
                certInfo=cert_info
            )

    except Exception as e:

        return ToolResult(
            tool="SSLcertLookup",
            status="error",
            target=target,
            summary=str(e)
        )


@tool
def censys(target: str) -> ToolResult:
    """
    Query Censys internet intelligence datasets for
    infrastructure information.

    Purpose:
    - Discover hosts, certificates, and services
      associated with a target.

    Use when:
    - Investigating infrastructure.
    - Correlating discovered hosts.
    - Looking for certificate relationships.
    - Identifying exposed services.

    Accepts:
    - Domain
    - Hostname
    - IP address

    Returns:
    - Hosts
    - Services
    - SSL certificates
    - Exposure information
    - Historical observations

    Investigation hints:
    - Use after subdomain enumeration.
    - Useful for pivoting from certificates to hosts.
    - Useful when Shodan returns limited results.
    """

    token = os.getenv("CENSYS_TOKEN")

    try:
        headers = {"Authorization": f"Bearer {token}"}

        ip = socket.gethostbyname(target)

        # Look up a specific IP
        response = requests.get(
            f"https://api.platform.censys.io/v3/global/asset/host/{ip}",
            headers=headers
        )
        result=response.json().get("result", {}).get("resource", {})

        return ToolResult(
            tool="censys",
            status="success",
            target=target,
            summary=f"Found censys records",
            ASN=result.get('autonomous_system', {}),
            Location=result.get("location", {}),
            whois_records=result.get("whois", {}),
            ports_and_services=result.get("services", []),
        )

    except Exception as e:

        return ToolResult(
            tool="censys",
            status="error",
            target=target,
            summary=str(e)
        )


@tool
def dnsDumpster(target: str) -> ToolResult:
    """
    Query DNSDumpster for DNS records and
    infrastructure information.

    Purpose:
    - Discover hosts, certificates, and services
      associated with a target.

    Use when:
    - Investigating infrastructure.
    - Correlating discovered hosts.
    - Looking for certificate relationships.
    - Identifying exposed services.
    - Looking for MX records and email servers.

    Accepts:
    - Domain
    - Hostname
    - IP address

    Returns:
    - Hosts
    - Services
    - MX records and email servers
    - Exposure information
    - Historical observations
    - DNS record types and relationships.

    Investigation hints:
    - Use after subdomain enumeration.
    - Useful for DNS reconnaissance.
    - Useful when Censys returns limited results.
    """

    api_key = os.getenv("DNS_DUMPSTER_API_KEY")

    try:
        headers = {"X-API-Key": f"{api_key}"}

        # Look up a specific IP
        response = requests.get(
            f"https://api.dnsdumpster.com/domain/{target}",
            headers=headers
        )
        print(response.json())

        return ToolResult(
            tool="dnsDumpster",
            status="success",
            target=target,
            summary=f"Found {len(response)} DNS Records",
            dns_records=response
        )

    except Exception as e:

        return ToolResult(
            tool="dnsDumpster",
            status="error",
            target=target,
            summary=str(e)
        )


TOOLS = [
    SSLcertLookup,
    subfinder,
    censys,
    dnsDumpster
]


TOOL_MAP = {
    "subfinder": subfinder,
    "censys": censys,
    "dnsdumpster": dnsDumpster,
    "ssl_certificate_search": SSLcertLookup,
    "finish": None
}