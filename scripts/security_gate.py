#!/usr/bin/env python3
"""Synthèse des rapports de sécurité et Security Gates (Partie 10).

Lit les rapports JSON de Semgrep, Gitleaks et Trivy, écrit un résumé Markdown
(résumé du run GitHub Actions si GITHUB_STEP_SUMMARY est défini, sinon la sortie
standard), émet des annotations GitHub (::error / ::warning) et renvoie le code 1
si la politique de blocage est enfreinte.

Exemples :
  python3 scripts/security_gate.py semgrep reports/semgrep.json --fail-on ERROR
  python3 scripts/security_gate.py gitleaks reports/gitleaks.json
  python3 scripts/security_gate.py trivy reports/trivy-sca-jar.json --gate "G4 Dépendances" \
      --fail-on CRITICAL --fixable-only

Aucune valeur de secret n'est jamais affichée (Gitleaks est lancé avec --redact et
seuls la règle, le fichier, la ligne et le commit sont repris ici).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: str) -> str:
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def annotate(level: str, title: str, message: str, file: str | None = None, line: int | None = None) -> None:
    props = [f"title={_escape_property(title)}"]
    if file:
        props.append(f"file={_escape_property(file)}")
    if line:
        props.append(f"line={line}")
    print(f"::{level} {','.join(props)}::{_escape_data(message)}")


def write_summary(markdown: str) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(markdown + "\n")
    else:
        print(markdown)


def cell(value: object) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def load(path: str):
    file = Path(path)
    if not file.exists():
        raise SystemExit(f"::error title=Security Gate::Rapport introuvable : {path} (l'analyse a échoué)")
    text = file.read_text(encoding="utf-8").strip()
    return json.loads(text) if text else []


def gate_semgrep(args: argparse.Namespace) -> int:
    fail_on = {s.strip().upper() for s in args.fail_on.split(",")}
    report = load(args.reports[0])
    results = report.get("results", [])
    errors = report.get("errors", [])
    blocking = [r for r in results if r["extra"]["severity"].upper() in fail_on]
    rows = []
    for r in results:
        severity = r["extra"]["severity"].upper()
        rule = r["check_id"].split(".")[-1]
        level = "error" if severity in fail_on else "warning"
        annotate(level, f"{args.gate} · {rule}", r["extra"]["message"], r["path"], r["start"]["line"])
        rows.append(f"| {severity} | `{rule}` | `{cell(r['path'])}:{r['start']['line']}` | {cell(r['extra']['message'])[:160]} |")
    status = "❌ BLOQUÉ" if blocking else "✅ OK"
    md = [f"### {args.gate} : {status}",
          f"{len(results)} résultat(s), dont {len(blocking)} bloquant(s) (sévérité {', '.join(sorted(fail_on))}). "
          f"Erreurs d'analyse : {len(errors)}."]
    if rows:
        md += ["", "| Sévérité | Règle | Emplacement | Message |", "|---|---|---|---|", *rows]
    write_summary("\n".join(md))
    return 1 if blocking else 0


def gate_gitleaks(args: argparse.Namespace) -> int:
    findings = load(args.reports[0]) or []
    rows = []
    for f in findings:
        annotate("error", f"{args.gate} · {f.get('RuleID')}",
                 f"Secret potentiel ({f.get('Description')}) – valeur masquée, commit {str(f.get('Commit'))[:7]}",
                 f.get("File"), f.get("StartLine"))
        rows.append(f"| `{cell(f.get('RuleID'))}` | `{cell(f.get('File'))}:{f.get('StartLine')}` | "
                    f"`{str(f.get('Commit'))[:7]}` | {cell(f.get('Date'))[:10]} | `{cell(f.get('Fingerprint'))[:60]}` |")
    status = "❌ BLOQUÉ" if findings else "✅ OK"
    md = [f"### {args.gate} : {status}",
          f"{len(findings)} secret(s) détecté(s) dans l'historique Git (valeurs masquées)."]
    if rows:
        md += ["", "| Règle | Emplacement | Commit | Date | Empreinte |", "|---|---|---|---|---|", *rows]
    write_summary("\n".join(md))
    return 1 if findings else 0


def gate_trivy(args: argparse.Namespace) -> int:
    fail_on = {s.strip().upper() for s in args.fail_on.split(",")}
    vuln_rows, misconf_rows, blocking = [], [], 0
    counts = {s: 0 for s in SEVERITIES}
    for path in args.reports:
        report = load(path)
        for result in report.get("Results", []) or []:
            target = result.get("Target", "")
            for v in result.get("Vulnerabilities", []) or []:
                sev = v.get("Severity", "UNKNOWN")
                counts[sev] = counts.get(sev, 0) + 1
                fixed = v.get("FixedVersion") or ""
                is_blocking = sev in fail_on and (fixed or not args.fixable_only)
                if is_blocking:
                    blocking += 1
                    annotate("error", f"{args.gate} · {v['VulnerabilityID']}",
                             f"{v['PkgName']} {v.get('InstalledVersion')} → corrigé en {fixed or 'aucune version'} "
                             f"({sev}) : {v.get('Title', '')}")
                if sev in ("CRITICAL", "HIGH") or is_blocking:
                    vuln_rows.append(f"| {'⛔' if is_blocking else ''} {sev} | {v['VulnerabilityID']} | `{cell(v['PkgName'])}` | "
                                     f"{cell(v.get('InstalledVersion'))} | {cell(fixed) or '—'} | {cell(target)[:40]} |")
            for m in result.get("Misconfigurations", []) or []:
                if m.get("Status", "FAIL") != "FAIL":
                    continue
                sev = m.get("Severity", "UNKNOWN")
                is_blocking = sev in fail_on
                if is_blocking:
                    blocking += 1
                    line = (m.get("CauseMetadata") or {}).get("StartLine")
                    annotate("error", f"{args.gate} · {m['ID']}", f"{m.get('Title')} : {m.get('Resolution', '')}", target, line)
                misconf_rows.append(f"| {'⛔' if is_blocking else ''} {sev} | {m['ID']} | {cell(m.get('Title'))} | `{cell(target)}` |")
    status = "❌ BLOQUÉ" if blocking else "✅ OK"
    policy = f"bloque {', '.join(sorted(fail_on))}" + (" avec correctif disponible" if args.fixable_only else "")
    found = ", ".join(f"{s} {counts[s]}" for s in reversed(SEVERITIES) if counts.get(s)) or "aucune"
    md = [f"### {args.gate} : {status}",
          f"Politique : {policy}. Vulnérabilités : {found}. Mauvaises configurations : {len(misconf_rows)}. "
          f"Éléments bloquants : {blocking}."]
    if vuln_rows:
        md += ["", "| Sévérité | CVE | Paquet | Installé | Corrigé | Cible |", "|---|---|---|---|---|---|", *vuln_rows]
    if misconf_rows:
        md += ["", "| Sévérité | Contrôle | Titre | Fichier |", "|---|---|---|---|", *misconf_rows]
    write_summary("\n".join(md))
    return 1 if blocking else 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")  # console Windows (cp1252)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="tool", required=True)
    for name, gate, default in (("semgrep", "G3 SAST", "ERROR"), ("gitleaks", "G2 Secrets", ""),
                                ("trivy", "G4 Vulnérabilités", "CRITICAL")):
        p = sub.add_parser(name)
        p.add_argument("reports", nargs="+")
        p.add_argument("--gate", default=gate)
        p.add_argument("--fail-on", default=default)
        p.add_argument("--fixable-only", action="store_true")
    args = parser.parse_args()
    handler = {"semgrep": gate_semgrep, "gitleaks": gate_gitleaks, "trivy": gate_trivy}[args.tool]
    code = handler(args)
    print(f"{args.gate} : {'ÉCHEC (bloquant)' if code else 'réussi'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
