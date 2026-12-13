#!/usr/bin/env python3
"""Cloud Incident Response Evidence Checker.

Scores declared cloud incident-response evidence and log coverage from a
JSON inventory. It never connects to a cloud account: you declare what
evidence you collect, how long you keep it, and how well it is protected,
and the tool reports readiness, gaps by incident-response phase, and the
MITRE ATT&CK (Cloud) detection coverage each gap weakens.

Dependency-free: Python 3.10+ standard library only. No network code.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

VERSION = "1.0.0"

# Evidence catalog: type -> (phase, critical, MITRE ATT&CK Cloud mapping, fix)
# Phases follow the NIST SP 800-61 incident-response lifecycle.
CATALOG = {
    "cloud_audit_log": ("detection", True, "T1078 Valid Accounts; T1562 Impair Defenses",
                        "Enable the provider audit trail in every account/region and ship it to a locked, central log account."),
    "identity_signin_log": ("detection", True, "T1078 Valid Accounts; T1110 Brute Force",
                            "Collect IdP sign-in and token-issuance logs, including MFA outcomes and conditional-access decisions."),
    "network_flow_log": ("analysis", False, "T1041 Exfiltration Over C2 Channel; T1021 Remote Services",
                         "Enable VPC/VNet flow logs on all production networks and retain them centrally."),
    "dns_query_log": ("analysis", False, "T1071.004 DNS; T1048 Exfiltration Over Alternative Protocol",
                      "Log resolver queries for workloads so DNS tunnelling and C2 lookups can be reconstructed."),
    "edr_telemetry": ("detection", True, "T1059 Command and Scripting Interpreter; T1055 Process Injection",
                      "Deploy EDR to cloud workloads and forward process, file and network telemetry off-host."),
    "storage_access_log": ("analysis", True, "T1530 Data from Cloud Storage; T1567 Exfiltration Over Web Service",
                           "Enable object-level access logging on storage buckets/containers holding sensitive data."),
    "database_audit_log": ("analysis", False, "T1005 Data from Local System; T1213 Data from Information Repositories",
                           "Turn on database audit logging for authentication, privilege grants and bulk reads/exports."),
    "kubernetes_audit_log": ("detection", False, "T1610 Deploy Container; T1609 Container Administration Command",
                             "Enable the Kubernetes API audit log and forward it outside the cluster."),
    "load_balancer_log": ("analysis", False, "T1190 Exploit Public-Facing Application",
                          "Keep load-balancer / API-gateway access logs with source IP, path, status and user agent."),
    "email_gateway_log": ("detection", False, "T1566 Phishing",
                          "Retain mail-gateway delivery, click and verdict logs to scope phishing incidents."),
    "backup_snapshot_catalog": ("recovery", True, "T1490 Inhibit System Recovery; T1486 Data Encrypted for Impact",
                                "Maintain an immutable, inventoried snapshot/backup catalog with tested restore points."),
    "forensic_image_inventory": ("containment", False, "T1070 Indicator Removal; T1562 Impair Defenses",
                                 "Predefine how disk/memory images are captured, hashed and stored before an incident forces improvisation."),
    "incident_timeline": ("lessons_learned", False, "TA0005 Defense Evasion (timeline reconstruction)",
                          "Keep a single timestamped incident timeline/ticket record for every declared incident."),
    "lessons_learned_register": ("lessons_learned", False, "TA0005 Defense Evasion (detection improvement loop)",
                                 "Record post-incident actions and verify each detection/evidence gap found is actually closed."),
}
PHASES = ["preparation", "detection", "analysis", "containment", "eradication", "recovery", "lessons_learned"]
# Preparation/eradication are evidenced indirectly; map catalog phases onto the
# full lifecycle for the gap report.
PHASE_OF = {k: v[0] for k, v in CATALOG.items()}

SOURCE_FIELDS = {"type", "enabled", "retention_days", "immutable", "centralized",
                 "time_synchronized", "coverage_percent", "last_verified_days_ago", "owner"}
TOP_FIELDS = {"name", "provider", "sources"}


class InputError(ValueError):
    pass


def _is_bool(v):
    return isinstance(v, bool)


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate(data):
    if not isinstance(data, dict):
        raise InputError("top level must be a JSON object")
    unknown = set(data) - TOP_FIELDS
    if unknown:
        raise InputError(f"unknown top-level field(s): {', '.join(sorted(unknown))}")
    if "sources" not in data or not isinstance(data["sources"], list):
        raise InputError("'sources' must be a list of evidence source objects")
    for opt in ("name", "provider"):
        if opt in data and not isinstance(data[opt], str):
            raise InputError(f"'{opt}' must be a string")
    seen = set()
    for i, s in enumerate(data["sources"]):
        where = f"sources[{i}]"
        if not isinstance(s, dict):
            raise InputError(f"{where} must be an object")
        unknown = set(s) - SOURCE_FIELDS
        if unknown:
            raise InputError(f"{where}: unknown field(s): {', '.join(sorted(unknown))}")
        t = s.get("type")
        if t not in CATALOG:
            raise InputError(f"{where}: 'type' must be one of: {', '.join(sorted(CATALOG))}")
        if t in seen:
            raise InputError(f"duplicate evidence source type: {t}")
        seen.add(t)
        if not _is_bool(s.get("enabled")):
            raise InputError(f"{where} ({t}): 'enabled' must be true or false")
        for f in ("immutable", "centralized", "time_synchronized"):
            if f in s and not _is_bool(s[f]):
                raise InputError(f"{where} ({t}): '{f}' must be true or false")
        for f, lo, hi in (("retention_days", 0, 36500), ("coverage_percent", 0, 100),
                          ("last_verified_days_ago", 0, 36500)):
            if f in s and (not _is_num(s[f]) or not lo <= s[f] <= hi):
                raise InputError(f"{where} ({t}): '{f}' must be a number between {lo} and {hi}")
        if "owner" in s and not isinstance(s["owner"], str):
            raise InputError(f"{where} ({t}): 'owner' must be a string")
    return data


def _retention_points(days):
    if days is None:
        return 0.0
    if days >= 365:
        return 10.0
    if days >= 90:
        return 8.0
    if days >= 30:
        return 5.0
    if days >= 7:
        return 2.0
    return 0.0


def _freshness_points(days):
    if days is None:
        return 0.0
    if days <= 30:
        return 15.0
    if days <= 90:
        return 10.0
    if days <= 180:
        return 5.0
    return 0.0


def score_source(src):
    """Per-source score 0-100: coverage 40, protection 45, freshness 15."""
    if not src or not src.get("enabled"):
        return {"coverage": 0.0, "protection": 0.0, "freshness": 0.0, "total": 0.0}
    coverage = 40.0 * float(src.get("coverage_percent", 100)) / 100.0
    protection = (_retention_points(src.get("retention_days"))
                  + (15.0 if src.get("immutable") else 0.0)
                  + (10.0 if src.get("centralized") else 0.0)
                  + (10.0 if src.get("time_synchronized") else 0.0))
    freshness = _freshness_points(src.get("last_verified_days_ago"))
    return {"coverage": round(coverage, 1), "protection": round(protection, 1),
            "freshness": round(freshness, 1), "total": round(coverage + protection + freshness, 1)}


def grade(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def verdict(score):
    return ("READY" if score >= 90 else "MOSTLY READY" if score >= 75
            else "GAPS" if score >= 60 else "NOT READY" if score >= 40 else "BLIND")


def analyze(data):
    validate(data)
    by_type = {s["type"]: s for s in data["sources"]}
    rows, findings = [], []
    for t, (phase, critical, mitre, fix) in CATALOG.items():
        src = by_type.get(t)
        sc = score_source(src)
        present = bool(src and src.get("enabled"))
        rows.append({"type": t, "phase": phase, "critical": critical, "present": present,
                     "score": sc["total"], "components": sc, "mitre_attack_cloud": mitre})
        def add(sev, title, detail):
            findings.append({"severity": sev, "evidence_type": t, "phase": phase,
                             "title": title, "detail": detail, "mitre_attack_cloud": mitre, "fix": fix})
        if not present:
            add("critical" if critical else "high", f"Missing evidence: {t}",
                f"No enabled {t.replace('_', ' ')} declared; {phase} decisions would rely on guesswork.")
            continue
        if float(src.get("coverage_percent", 100)) < 80:
            add("high" if critical else "medium", f"Partial coverage: {t}",
                f"Declared coverage is {src.get('coverage_percent')}%; blind accounts/regions/workloads remain.")
        rd = src.get("retention_days")
        if rd is None or rd < 90:
            add("high" if critical else "medium", f"Short retention: {t}",
                f"Retention is {rd if rd is not None else 'undeclared'} day(s); slow intrusions are usually found after 90 days.")
        if not src.get("immutable"):
            add("high", f"Evidence not immutable: {t}",
                "An attacker with admin rights could delete or alter this evidence before responders see it.")
        if not src.get("centralized"):
            add("medium", f"Evidence not centralized: {t}",
                "Logs left in the compromised account can be lost with it and slow cross-account correlation.")
        if not src.get("time_synchronized"):
            add("medium", f"Clock sync not assured: {t}",
                "Unsynchronized timestamps make a defensible incident timeline hard to build.")
        lv = src.get("last_verified_days_ago")
        if lv is None or lv > 90:
            add("medium", f"Collection not verified recently: {t}",
                f"Last verified {lv if lv is not None else 'never declared'} day(s) ago; silent pipeline failures go unnoticed.")
        if not src.get("owner"):
            add("low", f"No named owner: {t}", "Unowned evidence pipelines break quietly and nobody is paged.")
    score = round(sum(r["score"] for r in rows) / len(rows), 1)
    components = {k: round(sum(r["components"][k] for r in rows) / len(rows), 1)
                  for k in ("coverage", "protection", "freshness")}
    gaps_by_phase = {}
    for phase in PHASES:
        phase_rows = [r for r in rows if r["phase"] == phase]
        gaps_by_phase[phase] = {
            "evidence_types": len(phase_rows),
            "present": sum(1 for r in phase_rows if r["present"]),
            "missing": [r["type"] for r in phase_rows if not r["present"]],
            "phase_score": round(sum(r["score"] for r in phase_rows) / len(phase_rows), 1) if phase_rows else None,
        }
    # Preparation and eradication have no direct log type; score them from the
    # evidence that makes them possible and say so explicitly.
    gaps_by_phase["preparation"] = {"evidence_types": 0, "present": 0, "missing": [],
                                    "phase_score": components["freshness"] * 100 / 15 if False else round(min(100.0, score), 1),
                                    "note": "Inferred from overall verified coverage; preparation is proven by tested, owned pipelines."}
    gaps_by_phase["eradication"] = {"evidence_types": 0, "present": 0, "missing": [],
                                    "phase_score": gaps_by_phase["containment"]["phase_score"],
                                    "note": "Inferred from containment evidence (forensic inventory) plus audit logs."}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank[f["severity"]], f["evidence_type"], f["title"]))
    return {
        "tool": "cloud-incident-response-evidence-checker", "version": VERSION,
        "name": data.get("name", "unnamed cloud estate"), "provider": data.get("provider", "undeclared"),
        "score": score, "grade": grade(score), "verdict": verdict(score),
        "components": components,
        "evidence_present": sum(1 for r in rows if r["present"]),
        "evidence_expected": len(rows),
        "gaps_by_phase": gaps_by_phase,
        "evidence": rows, "findings": findings,
        "summary": (f"{sum(1 for r in rows if r['present'])}/{len(rows)} evidence types enabled; "
                    f"{len(findings)} finding(s), "
                    f"{sum(1 for f in findings if f['severity'] == 'critical')} critical."),
    }


def render_text(r):
    lines = [f"Cloud Incident Response Evidence Checker v{r['version']}",
             f"Estate: {r['name']}  Provider: {r['provider']}",
             f"Readiness score: {r['score']}/100  Grade: {r['grade']}  Verdict: {r['verdict']}",
             f"Components (avg per evidence type): coverage {r['components']['coverage']}/40, "
             f"protection {r['components']['protection']}/45, freshness {r['components']['freshness']}/15",
             r["summary"], "", "Gaps by incident-response phase:"]
    for phase in PHASES:
        g = r["gaps_by_phase"][phase]
        missing = ", ".join(g["missing"]) if g["missing"] else "none"
        lines.append(f"  {phase:<16} score {g['phase_score']}  present {g['present']}/{g['evidence_types']}  missing: {missing}")
        if g.get("note"):
            lines.append(f"  {'':<16} note: {g['note']}")
    lines += ["", "Findings (most severe first):"]
    if not r["findings"]:
        lines.append("  None. Keep verifying collection on a schedule.")
    for f in r["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['title']} (phase: {f['phase']})")
        lines.append(f"      {f['detail']}")
        lines.append(f"      MITRE ATT&CK (Cloud): {f['mitre_attack_cloud']}")
        lines.append(f"      Fix: {f['fix']}")
    lines += ["", "Declared-data assessment only: this tool reads a JSON inventory and never connects to a cloud account."]
    return "\n".join(lines) + "\n"


def render_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "evidence_type", "phase", "title", "detail", "mitre_attack_cloud", "fix"])
    for f in r["findings"]:
        w.writerow([f["severity"], f["evidence_type"], f["phase"], f["title"], f["detail"],
                    f["mitre_attack_cloud"], f["fix"]])
    return buf.getvalue()


def main(argv=None):
    p = argparse.ArgumentParser(description="Score declared cloud IR evidence/log coverage (JSON in, no cloud connection).")
    p.add_argument("input", help="Path to the evidence inventory JSON file")
    p.add_argument("--format", choices=("text", "json", "csv"), default="text")
    p.add_argument("--output", help="Write the report to this file instead of stdout")
    p.add_argument("--fail-below", type=float, metavar="SCORE",
                   help="Exit 1 if the readiness score is below SCORE (CI gate)")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = p.parse_args(argv)
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr); return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON in {args.input}: {e}", file=sys.stderr); return 2
    try:
        result = analyze(data)
    except InputError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    out = {"text": render_text, "json": lambda r: json.dumps(r, indent=2) + "\n",
           "csv": render_csv}[args.format](result)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if args.fail_below is not None and result["score"] < args.fail_below:
        print(f"fail-below: score {result['score']} is below {args.fail_below}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
