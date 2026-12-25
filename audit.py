"""Inspect saved HTTP response headers without making network requests."""
import argparse
import json
import html
from policy import review_policy
from pathlib import Path

RULES = {
    "strict-transport-security": "Consider HSTS for HTTPS-only deployments.",
    "content-security-policy": "Define a policy appropriate to your application.",
    "x-content-type-options": "Consider nosniff.",
    "referrer-policy": "Choose a privacy-preserving referrer policy.",
    "permissions-policy": "Restrict unnecessary browser capabilities.",
}

def audit(headers):
    normalized = {k.lower(): str(v).strip() for k, v in headers.items()}
    return [{"header": key, "status": "present" if normalized.get(key) else "review",
             "guidance": guidance} for key, guidance in RULES.items()]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON object of response headers")
    parser.add_argument("--format", choices=["json", "html"], default="json")
    args = parser.parse_args()
    try:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            raise ValueError("Expected an object with string values")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    results = audit(data)
    if args.format == "json":
        print(json.dumps({'header_checks': results, 'policy_observations': review_policy(data)}, indent=2))
    else:
        rows = "".join("<tr>" + "".join("<td>" + html.escape(v) + "</td>" for v in r.values()) + "</tr>" for r in results)
        rows += ''.join('<tr>' + ''.join('<td>' + html.escape(v) + '</td>' for v in r.values()) + '</tr>' for r in review_policy(data))
        print('<!doctype html><html lang="en"><meta charset="utf-8"><title>OpenSec Audit</title><h1>Header review</h1><table><tr><th>Header</th><th>Status</th><th>Guidance</th></tr>' + rows + '</table></html>')

if __name__ == "__main__":
    main()
