#!/usr/bin/env python3
# NAMI-OSINT | Public-source intelligence toolkit
# Author: Dr. Mostafa Nami
import argparse
import concurrent.futures
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
USER_AGENT = "NAMI-OSINT/1.0 (+public-source research)"

SITES = {
    "GitHub": "https://github.com/{}",
    "GitLab": "https://gitlab.com/{}",
    "Reddit": "https://www.reddit.com/user/{}",
    "Pinterest": "https://www.pinterest.com/{}/",
    "Keybase": "https://keybase.io/{}",
    " about.me": "https://about.me/{}",
    "HackerOne": "https://hackerone.com/{}",
    "Replit": "https://replit.com/@{}",
    "CodePen": "https://codepen.io/{}",
    "Product Hunt": "https://www.producthunt.com/@{}",
    "Medium": "https://medium.com/@{}",
    "Twitch": "https://www.twitch.tv/{}",
    "YouTube": "https://www.youtube.com/@{}",
    "Mastodon (search)": "https://mastodon.social/@{}",
}

def request(url, timeout=12, method="GET"):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/html"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            data = response.read(2_000_000)
            return response.status, data.decode("utf-8", "replace"), response.headers
    except urllib.error.HTTPError as exc:
        return exc.code, "", exc.headers
    except Exception as exc:
        return None, str(exc), {}

def get_json(url):
    status, body, _ = request(url)
    if status and 200 <= status < 300:
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return None
    return None

def banner():
    print(r"""
 _   _   _    __  __ ___      ___  ____ ___ _   _ _____
| \ | | / \  |  \/  |_ _|    / _ \/ ___|_ _| \ | |_   _|
|  \| |/ _ \ | |\/| || |____| | | \___ \| ||  \| | | |
| |\  / ___ \| |  | || |____| |_| |___) | || |\  | | |
|_| \_/_/   \_\_|  |_|___|    \___/|____/___|_| \_| |_|
             PUBLIC-SOURCE INTELLIGENCE
""")
    print(f"  NAMI-OSINT v{VERSION}  |  Author: Dr. Mostafa Nami")
    print("  Research. Correlate. Verify.\n")

def clean_domain(value):
    value = value.strip()
    value = re.sub(r"^https?://", "", value, flags=re.I).split("/")[0].split(":")[0]
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", value) or "." not in value:
        raise ValueError("Invalid domain.")
    return value.lower()

def dns_lookup(domain, record_type):
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": domain, "type": record_type})
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=12) as res:
            payload = json.loads(res.read().decode())
        return [x.get("data", "") for x in payload.get("Answer", [])]
    except Exception:
        return []

def domain_report(raw_domain):
    domain = clean_domain(raw_domain)
    print(f"\n[+] DOMAIN INTELLIGENCE: {domain}")
    try:
        print(f"  Resolved IP: {', '.join(sorted(set(socket.gethostbyname_ex(domain)[2]))) or 'Not found'}")
    except socket.gaierror:
        print("  Resolved IP: Not found")
    for record in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        values = dns_lookup(domain, record)
        print(f"  {record:<5}:")
        if values:
            for item in values[:12]:
                print(f"          {item}")
        else:
            print("          No public record returned")
    rdap = get_json("https://rdap.org/domain/" + urllib.parse.quote(domain))
    if rdap:
        print("\n  RDAP registration:")
        print(f"    Handle: {rdap.get('handle', 'N/A')}")
        print(f"    Status: {', '.join(rdap.get('status', [])) or 'N/A'}")
        print(f"    Events:")
        for event in rdap.get("events", []):
            print(f"      {event.get('eventAction', 'event')}: {event.get('eventDate', 'N/A')}")
        print("    Nameservers:")
        for ns in rdap.get("nameservers", [])[:8]:
            print(f"      {ns.get('ldhName', 'N/A')}")
    else:
        print("\n  RDAP: No registration data returned")
    print("\n  Note: DNS/RDAP data can be incomplete or cached.")

def username_check(username):
    username = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", username):
        raise ValueError("Username must be 1–40 characters: letters, digits, dot, underscore or hyphen.")
    print(f"\n[+] USERNAME FOOTPRINT: @{username}")
    def check(item):
        name, template = item
        url = template.format(urllib.parse.quote(username))
        status, _, _ = request(url, timeout=10)
        if status == 200:
            state = "POSSIBLE PROFILE"
        elif status == 404:
            state = "NOT FOUND"
        elif status in (301, 302, 401, 403):
            state = f"RESTRICTED / REDIRECT ({status})"
        elif status is None:
            state = "CHECK FAILED"
        else:
            state = f"HTTP {status}"
        return name, url, state
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(check, SITES.items()))
    for name, url, state in results:
        mark = "+" if state == "POSSIBLE PROFILE" else "-"
        print(f"  [{mark}] {name:<18} {state}")
        print(f"      {url}")
    print("\n  IMPORTANT: HTTP 200 is only a lead, not proof of identity.")

def ip_report(value):
    value = value.strip()
    try:
        socket.inet_pton(socket.AF_INET if ":" not in value else socket.AF_INET6, value)
    except OSError:
        raise ValueError("Enter a valid public IP address.")
    if value.startswith(("10.", "192.168.", "127.", "169.254.")) or value == "::1" or value.startswith("fc"):
        print("[!] This is a private, loopback or local-use address. Public geolocation is not applicable.")
        return
    data = get_json("http://ip-api.com/json/" + urllib.parse.quote(value) + "?fields=status,message,continent,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query")
    if not data or data.get("status") != "success":
        print("[!] Public IP information unavailable.")
        return
    print(f"\n[+] IP INTELLIGENCE: {value}")
    for key, label in [
        ("continent", "Continent"), ("country", "Country"), ("regionName", "Region"),
        ("city", "City"), ("zip", "Postal code"), ("timezone", "Timezone"),
        ("isp", "ISP"), ("org", "Organization"), ("as", "ASN"),
        ("lat", "Latitude"), ("lon", "Longitude")
    ]:
        if data.get(key) not in (None, ""):
            print(f"  {label:<15}: {data[key]}")
    print("\n  Geolocation is approximate and identifies network infrastructure, not a person's exact location.")

def email_check(email):
    email = email.strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Invalid email format.")
    local, domain = email.rsplit("@", 1)
    domain = clean_domain(domain)
    print(f"\n[+] EMAIL DOMAIN CHECK: {email}")
    mx = dns_lookup(domain, "MX")
    a = dns_lookup(domain, "A")
    print(f"  Syntax: Valid basic format")
    print(f"  Domain: {domain}")
    print(f"  MX records: {len(mx)}")
    for item in mx[:10]:
        print(f"    {item}")
    print(f"  A records: {', '.join(a) if a else 'None returned'}")
    print("  Mailbox existence: Not tested (no message sent).")

def url_report(raw_url):
    url = raw_url.strip()
    parsed = urllib.parse.urlparse(url if "://" in url else "https://" + url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    print(f"\n[+] URL METADATA: {parsed.geturl()}")
    print(f"  Host: {parsed.hostname}")
    print(f"  Scheme: {parsed.scheme}")
    print(f"  Port: {parsed.port or ('443' if parsed.scheme == 'https' else '80')}")
    print(f"  Path: {parsed.path or '/'}")
    print(f"  Query keys: {', '.join(urllib.parse.parse_qs(parsed.query).keys()) or 'None'}")
    status, _, headers = request(parsed.geturl(), timeout=12)
    print(f"  HTTP status: {status if status is not None else 'Request failed'}")
    for key in ("Server", "Content-Type", "Content-Length", "Last-Modified", "X-Powered-By"):
        if headers.get(key):
            print(f"  {key}: {headers.get(key)}")
    print("  No page content or credentials are collected.")

def save_report(content, filename):
    with open(filename, "w", encoding="utf-8") as file:
        file.write(content)

def menu():
    banner()
    while True:
        print("  [1] Username footprint")
        print("  [2] Domain intelligence (DNS + RDAP)")
        print("  [3] Public IP intelligence")
        print("  [4] Email domain validation")
        print("  [5] URL metadata")
        print("  [0] Exit")
        choice = input("\nNAMI > ").strip()
        try:
            if choice == "1":
                username_check(input("Username: "))
            elif choice == "2":
                domain_report(input("Domain: "))
            elif choice == "3":
                ip_report(input("IP address: "))
            elif choice == "4":
                email_check(input("Email: "))
            elif choice == "5":
                url_report(input("URL: "))
            elif choice == "0":
                print("NAMI-OSINT closed.")
                break
            else:
                print("[!] Choose a valid option.")
        except (ValueError, KeyboardInterrupt) as exc:
            print(f"\n[!] {exc}")
        input("\nPress Enter to continue...")

def main():
    parser = argparse.ArgumentParser(description="NAMI-OSINT public-source intelligence toolkit")
    sub = parser.add_subparsers(dest="command")
    for command, help_text in [
        ("username", "Search public profile URLs for a username"),
        ("domain", "Collect public DNS and RDAP data"),
        ("ip", "Look up public IP network metadata"),
        ("email", "Validate email format and domain mail records"),
        ("url", "Inspect public URL response metadata"),
    ]:
        p = sub.add_parser(command, help=help_text)
        p.add_argument("value")
    args = parser.parse_args()
    if not args.command:
        menu()
        return
    try:
        {"username": username_check, "domain": domain_report, "ip": ip_report,
         "email": email_check, "url": url_report}[args.command](args.value)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()
