"""Offline configuration observations; not a vulnerability verdict."""
def review_policy(headers):
    h = {k.lower(): v.strip() for k, v in headers.items()}
    findings = []
    def add(header, observation, guidance):
        findings.append(dict(header=header, observation=observation, guidance=guidance))
    hsts = h.get("strict-transport-security", "")
    ages = [p.split("=", 1)[1].strip() for p in hsts.split(";") if p.strip().lower().startswith("max-age=")]
    if len(ages) != 1 or not ages[0].isdigit() or int(ages[0]) == 0:
        add("HSTS", "No unambiguous positive max-age", "Review HTTPS readiness and HSTS lifetime.")
    csp = h.get("content-security-policy", "")
    directives = {}
    for part in csp.split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), tokens[1:])
    scripts = directives.get("script-src", directives.get("default-src", []))
    if not scripts or "*" in scripts or "'unsafe-inline'" in scripts:
        add("CSP", "Script policy needs contextual review", "Review script sources and nonce/hash-based policies.")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add("X-Content-Type-Options", "nosniff not observed", "Review MIME handling and enable nosniff where appropriate.")
    return findings
