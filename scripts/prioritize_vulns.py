#!/usr/bin/env python3
"""Matrice de priorisation des vulnérabilités (Partie 6, §8.2).

Enrichit les CVE d'un ou plusieurs rapports Trivy (JSON) avec :
  - le score CVSS v3 (fourni par Trivy) ;
  - la probabilité d'exploitation EPSS (FIRST, https://api.first.org/data/v1/epss) ;
  - la présence dans le catalogue CISA KEV (vulnérabilités exploitées activement) ;
  - la disponibilité d'une version corrigée.

Score automatique = CVSS + 3 si KEV + 2 si EPSS >= 10 % (+1 si EPSS >= 1 %) + 0,5 si correctif.
Priorité : P1 (KEV ou score >= 10) · P2 (>= 8) · P3 (>= 5) · P4 (sinon).
L'exposition et l'utilisation effective du composant ne sont pas déductibles d'un
rapport : elles sont évaluées manuellement dans docs/sca-dependances.md.

Usage : python3 scripts/prioritize_vulns.py reports/trivy-*.json --output reports/sca-prioritization.md
Les sources EPSS/KEV indisponibles sont signalées « n/d » (l'analyse ne bloque pas).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

EPSS_API = "https://api.first.org/data/v1/epss?cve="
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HEADERS = {"User-Agent": "task-api-security-pipeline"}


def fetch_json(url: str):
    request = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def cvss_score(vuln: dict) -> float:
    scores = [v.get("V3Score") for v in (vuln.get("CVSS") or {}).values() if v.get("V3Score")]
    return max(scores) if scores else {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 2.0}.get(vuln.get("Severity"), 0.0)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")  # console Windows (cp1252)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("reports", nargs="+")
    parser.add_argument("--output", default="-")
    parser.add_argument("--min-severity", default="MEDIUM", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    args = parser.parse_args()
    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    vulns: dict[tuple[str, str], dict] = {}
    for path in args.reports:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
        for result in report.get("Results", []) or []:
            for v in result.get("Vulnerabilities", []) or []:
                if v.get("Severity") not in order or order.index(v["Severity"]) < order.index(args.min_severity):
                    continue
                vulns[(v["VulnerabilityID"], v["PkgName"])] = v

    cves = sorted({vid for vid, _ in vulns if vid.startswith("CVE-")})
    epss, kev, sources = {}, set(), []
    try:
        for i in range(0, len(cves), 50):
            for item in fetch_json(EPSS_API + ",".join(cves[i:i + 50])).get("data", []):
                epss[item["cve"]] = (float(item["epss"]), float(item["percentile"]), item.get("date"))
        sources.append("EPSS (FIRST)")
    except Exception as exc:  # noqa: BLE001 - source externe facultative
        sources.append(f"EPSS indisponible ({exc.__class__.__name__})")
    try:
        catalog = fetch_json(KEV_URL)
        kev = {v["cveID"] for v in catalog.get("vulnerabilities", [])}
        sources.append(f"CISA KEV {catalog.get('catalogVersion')}")
    except Exception as exc:  # noqa: BLE001
        sources.append(f"CISA KEV indisponible ({exc.__class__.__name__})")

    rows = []
    for (vid, pkg), v in vulns.items():
        cvss = cvss_score(v)
        e = epss.get(vid)
        in_kev = vid in kev
        fixed = v.get("FixedVersion") or ""
        score = cvss + (3 if in_kev else 0) + (2 if e and e[0] >= 0.10 else 1 if e and e[0] >= 0.01 else 0) + (0.5 if fixed else 0)
        priority = "P1" if in_kev or score >= 10 else "P2" if score >= 8 else "P3" if score >= 5 else "P4"
        rows.append((priority, -score, vid, pkg, v, cvss, e, in_kev, fixed))
    rows.sort()

    lines = ["## Matrice de priorisation des vulnérabilités", "",
             f"Sources : Trivy (CVSS) · {' · '.join(sources)}. {len(rows)} vulnérabilité(s) de sévérité ≥ {args.min_severity}.", ""]
    if rows:
        lines += ["| Priorité | CVE | Paquet | Installé → corrigé | Sévérité | CVSS | EPSS (centile) | KEV | Score |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for priority, neg, vid, pkg, v, cvss, e, in_kev, fixed in rows:
            epss_txt = f"{e[0] * 100:.2f} % ({e[1] * 100:.0f}e)" if e else "n/d"
            lines.append(f"| **{priority}** | {vid} | `{pkg}` | {v.get('InstalledVersion')} → {fixed or 'aucun'} | "
                         f"{v.get('Severity')} | {cvss:.1f} | {epss_txt} | {'⚠️ oui' if in_kev else 'non'} | {-neg:.1f} |")
    else:
        lines.append("Aucune vulnérabilité à prioriser.")
    lines += ["", "Barème : score = CVSS + 3 (KEV) + 2 (EPSS ≥ 10 %) ou 1 (EPSS ≥ 1 %) + 0,5 (correctif disponible) ; "
              "P1 = KEV ou score ≥ 10, P2 ≥ 8, P3 ≥ 5, P4 sinon. Exposition et usage réel : évaluation manuelle."]
    output = "\n".join(lines) + "\n"
    if args.output == "-":
        print(output)
    else:
        Path(args.output).write_text(output, encoding="utf-8")
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
