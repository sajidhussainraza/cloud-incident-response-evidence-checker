<p align="center">
  <img src="assets/banner.svg" alt="Cloud Incident Response Evidence Checker banner" width="1280">
</p>

<h1 align="center">Cloud Incident Response Evidence Checker</h1>

<p align="center"><strong>When the incident hits, you do not rise to the occasion - you fall to the level of your evidence. This dependency-free Python CLI scores your declared cloud incident-response evidence and log coverage, shows the gaps phase by phase, and maps every gap to the MITRE ATT&CK (Cloud) detection coverage it weakens.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Features

- 14-type evidence catalog (audit, identity, flow, DNS, EDR, storage, database, Kubernetes, load balancer, email, backups, forensics, timeline, lessons learned).
- Per-source scoring: coverage 40, protection 45 (retention, immutability, centralization, clock sync), verification freshness 15.
- Gaps grouped by NIST SP 800-61 incident-response phase, with preparation/eradication inference stated explicitly.
- Every finding carries severity, MITRE ATT&CK (Cloud) mapping and a concrete fix.
- Text, JSON and CSV output, a `--fail-below` CI gate, strict input validation.
- Python 3.10+ standard library only. No installation, no dependencies, no network, no cloud credentials.

> Only assess systems and data you own or have permission to assess. This
> tool only reads a JSON file you declare: it has no network code at all.
> All shipped samples are synthetic.

## Quick start

```bash
python3 cloud_incident_response_evidence_checker.py examples/sample-weak.json
python3 cloud_incident_response_evidence_checker.py examples/sample-mixed.json --format json
python3 cloud_incident_response_evidence_checker.py examples/sample-strong.json --format csv --fail-below 60
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Use `--output report.txt` to write the report to a file
instead of stdout.

## Input format

```json
{
  "name": "fintech production estate (synthetic)",
  "provider": "aws",
  "sources": [
    {"type": "cloud_audit_log", "enabled": true, "retention_days": 400,
     "immutable": true, "centralized": true, "time_synchronized": true,
     "coverage_percent": 100, "last_verified_days_ago": 7, "owner": "ir-team"}
  ]
}
```

Declare one object per evidence type you collect. Types not declared (or `enabled: false`) count as missing. `coverage_percent` is the share of accounts/regions/workloads actually covered; `last_verified_days_ago` is when someone last proved the pipeline delivers usable records, not when it was configured. Unknown fields and invalid values are rejected with a
specific error message. See [docs/model.md](docs/model.md) for the model and
[docs/scoring.md](docs/scoring.md) for exact scoring rules.

## Examples

| Sample | What it shows |
|---|---|
| `examples/sample-strong.json` | A well-run setup; expect a high score and few or no findings. |
| `examples/sample-mixed.json` | A realistic partial setup with the most common gaps. |
| `examples/sample-weak.json` | A neglected setup; expect a low score and a prioritized fix list. |

Each sample ships with generated `-output.txt`, `-output.json` and
`-output.csv` reports so you can see the exact output before running anything.

## Documentation

- [docs/scoring.md](docs/scoring.md) - exact scoring rules and thresholds.
- [docs/model.md](docs/model.md) - the model behind the checks and its assumptions.
- [docs/lab-guide.md](docs/lab-guide.md) - how to use it in a lab or CI pipeline.

## Tests

```bash
python3 tests/run_tests.py
```

## Author

Sajid Hussain Raza - cybersecurity lecturer, AI security engineer and red
teamer, Cyber Legends (Lahore).

## License

MIT - see [LICENSE](LICENSE).
