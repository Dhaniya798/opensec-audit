# OpenSec Audit

[![Tests](https://github.com/Dhaniya798/opensec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Dhaniya798/opensec-audit/actions/workflows/ci.yml)

Dependency-free Python runtime tools for offline HTTP header review and single authorized HTTPS endpoint inspection. Version 0.2.0 is under development.

## Install

Requires Python 3.10+. Clone this repository and run:

```sh
python -m pip install .
opensec-audit examples/headers.json
opensec-live https://example.com/ --authorized
```

Use the live command only for endpoints you own or have permission to review. It performs one HEAD request, validates TLS using the system trust store, does not follow redirects, and does not retain cookie values.

## Reports

```sh
python audit.py examples/headers.json --format html > report.html
python live_audit.py https://example.com/ --authorized --format csv
python -m unittest -v
```

JSON live reports include certificate expiration, negotiated TLS version, HTTP status, header presence and cookie attribute observations. CSV contains header checks only.

## Docker

```sh
docker build -t opensec-audit .
docker run --rm -v "$PWD/examples:/data:ro" opensec-audit /data/headers.json
```

## Limitations

Header presence is not proof of secure configuration. The percentage is coverage of five header names, not a security grade. HEAD responses may differ from GET. TLS verification is not a comprehensive cipher or protocol audit. Cookie attributes need application context. No crawling, exploitation or authentication testing. HTML output currently supports offline snapshots only. Do not submit secrets or private target data in issues.

## Contributing

See CONTRIBUTING.md, SECURITY.md and CHANGELOG.md. Run the tests and include sanitized fixtures with proposed changes.

MIT licensed.

## Configuration observations and quality checks

Offline and live JSON reports include contextual HSTS, CSP and nosniff observations. Live reports also show the negotiated cipher, not an enumeration of supported ciphers. The quality workflow checks installation on Linux, Windows and macOS and builds and runs the offline Docker example. These observations are not a comprehensive security verdict.
