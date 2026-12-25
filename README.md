# OpenSec Audit

An early-stage, dependency-free Python tool for reviewing HTTP response header snapshots locally. Designed for developers and authorized security reviewers.

## Quick start

Requires Python 3.10 or later.

```sh
python audit.py examples/headers.json
python audit.py examples/headers.json --format html > report.html
python -m unittest -v
```

Supply a JSON object containing response header names and string values from your own application. No network requests are made. Avoid including cookies, credentials or personal data.

## Scope and limitations

The tool checks presence of five common security headers, not their semantic correctness. Missing headers require contextual review and do not automatically establish a vulnerability. A present header does not establish security. TLS analysis, live HTTP collection and richer policy validation are future work.

## Contributing

Open an issue with a reproducible, sanitized example or submit a pull request with tests. See CONTRIBUTING.md and SECURITY.md.
