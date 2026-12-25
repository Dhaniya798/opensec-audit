<div align="center">

# OpenSec Audit

**A small, readable toolkit for HTTP header and HTTPS configuration reviews.**

[![Tests](https://github.com/Dhaniya798/opensec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Dhaniya798/opensec-audit/actions/workflows/ci.yml)
[![Quality checks](https://github.com/Dhaniya798/opensec-audit/actions/workflows/quality.yml/badge.svg)](https://github.com/Dhaniya798/opensec-audit/actions/workflows/quality.yml)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Development version](https://img.shields.io/badge/version-0.2.0%20dev-orange)

[Quick start](#quick-start) · [What it checks](#what-it-checks) · [Reports](#reports) · [Development](#development)

</div>

---

OpenSec Audit is intended for developers and authorized security reviewers who want a straightforward first look at response headers and HTTPS settings. It uses the Python standard library at runtime and produces reports that can be reviewed without a separate dashboard.

> **Project status:** Early development (0.2.0). Findings are review prompts, not confirmed vulnerabilities or a comprehensive security assessment.

## What it checks

| Area | Observations |
| --- | --- |
| HTTP headers | HSTS, CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Policy configuration | Selected HSTS lifetime, CSP script-source and nosniff checks |
| TLS | Certificate validation, expiry, negotiated protocol and cipher |
| Cookies | Presence of Secure, HttpOnly and SameSite attributes; no cookie values in reports |
| Reporting | Offline JSON/HTML; live JSON/header-only CSV |

## Quick start

Python 3.10 or newer is required.

```sh
git clone https://github.com/Dhaniya798/opensec-audit.git
cd opensec-audit
python -m pip install .
```

### 1. Review a saved header snapshot

No network access is needed. Try the included synthetic fixture:

```sh
opensec-audit examples/headers.json
```

Or provide your own JSON object with header names and string values. Remove cookies, credentials and personal data before saving or sharing it.

### 2. Review an authorized HTTPS endpoint

Replace the illustrative URL with an endpoint you own or have explicit permission to review.

```sh
opensec-live https://example.com/ --authorized
```

The live command uses standard HTTPS port 443, validates certificates with the system trust store, sends one HEAD request and does not follow redirects.

## Reports

| Output | Command |
| --- | --- |
| Offline JSON | `python audit.py examples/headers.json` |
| Offline HTML | `python audit.py examples/headers.json --format html > report.html` |
| Live JSON | `opensec-live https://example.com/ --authorized` |
| Live header CSV | `opensec-live https://example.com/ --authorized --format csv` |

A live JSON report includes HTTP status, certificate expiry, negotiated TLS details, header checks, policy observations and cookie attribute observations. The header presence percentage measures coverage of five header names only; it is not a website security score.

## Docker

For the offline example, using a POSIX shell:

```sh
docker build -t opensec-audit .
docker run --rm -v "$PWD/examples:/data:ro" opensec-audit /data/headers.json
```

The container runs as a non-root user.

## Development

```sh
python -m unittest -v
```

The [test workflow](.github/workflows/ci.yml) covers Python 3.10 and 3.12. The [quality workflow](.github/workflows/quality.yml) checks installation on Linux, Windows and macOS and builds and runs the Docker example. Badges above reflect GitHub's reported workflow status.

| File | Purpose |
| --- | --- |
| [audit.py](audit.py) | Offline review and reporting |
| [live_audit.py](live_audit.py) | Authorized HTTPS inspection |
| [policy.py](policy.py) | Configuration observations |
| [examples/](examples/) | Synthetic sample input |
| [test_audit.py](test_audit.py), [test_live_audit.py](test_live_audit.py), [test_policy.py](test_policy.py) | Unit tests |

## Scope and limitations

- Header presence does not establish secure configuration; policy observations require context.
- HEAD responses may differ from GET responses.
- Negotiated TLS details do not enumerate all supported protocols or ciphers.
- Cookie attribute presence does not establish that the attributes are correctly configured.
- No crawling, exploitation or authentication testing. Live HTML output is not implemented.

## Contributing

Small, reproducible improvements are welcome. Include sanitized examples and tests with changes. See [contribution guidelines](CONTRIBUTING.md), [security policy](SECURITY.md) and [changelog](CHANGELOG.md).

Please do not publish secrets or private target data in issues.

---

Licensed under the [MIT License](LICENSE).
