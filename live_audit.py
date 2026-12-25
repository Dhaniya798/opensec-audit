"""Single authorized HTTPS endpoint review; no crawling or redirects."""
import argparse
import csv
import http.client
import json
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit
from audit import audit
from policy import review_policy

def review(url):
    target = urlsplit(url)
    if target.scheme != "https" or not target.hostname or target.username or target.password or target.fragment:
        raise ValueError("Supply an HTTPS URL without credentials or fragment")
    if target.port not in (None, 443):
        raise ValueError("Only standard HTTPS port 443 is supported")
    conn = http.client.HTTPSConnection(target.hostname, timeout=10, context=ssl.create_default_context())
    try:
        conn.connect()
        cert = conn.sock.getpeercert()
        protocol = conn.sock.version()
        cipher = conn.sock.cipher()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        path = target.path or "/"
        if target.query:
            path += "?" + target.query
        conn.request("HEAD", path, headers={"User-Agent": "OpenSec-Audit/0.2"})
        response = conn.getresponse()
        headers = response.getheaders()
        checks = audit(dict(headers))
        cookies = []
        for name, value in headers:
            if name.lower() == "set-cookie":
                attrs = {part.strip().split("=", 1)[0].lower() for part in value.split(";")[1:]}
                cookies.append({"secure": "secure" in attrs, "httponly": "httponly" in attrs, "samesite": "samesite" in attrs})
        return {"http_status": response.status, "tls_protocol": protocol, "negotiated_cipher": cipher,
                "policy_observations": review_policy(dict(headers)),
                "certificate_expires_utc": expires.isoformat(),
                "certificate_days_remaining": (expires - datetime.now(timezone.utc)).days,
                "header_checks": checks, "cookie_attributes": cookies,
                "header_presence_percent": round(100 * sum(r["status"] == "present" for r in checks) / len(checks))}
    finally:
        conn.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--authorized", action="store_true", help="Confirm permission to review this endpoint")
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    args = parser.parse_args()
    if not args.authorized:
        parser.error("Authorization confirmation is required")
    try:
        result = review(args.url)
    except (ValueError, OSError, http.client.HTTPException) as exc:
        parser.exit(1, f"Review failed: {exc}\n")
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=["header", "status", "guidance"])
        writer.writeheader()
        writer.writerows(result["header_checks"])

if __name__ == "__main__":
    main()
