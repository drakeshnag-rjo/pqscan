"""pqscan command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .cbom import build_cbom
from .certs import scan_cert_files
from .code_scan import scan_code
from .score import SEVERITY_ORDER, cert_findings, is_inconclusive, score, tls_findings, worst
from .tls_scan import scan_targets


def _targets(args) -> list[str]:
    out = list(args.targets)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8-sig").splitlines():
            line = line.split("#")[0].strip()
            if line:
                out.append(line)
    return out


def _analyze_tls(results: list[dict], args) -> list[dict]:
    rows = []
    for r in results:
        f = tls_findings(r, args.profile, args.data_lifetime_years, args.crqc_years, args.migration_years)
        value, grade = score(f)
        inconclusive = is_inconclusive(f)
        if inconclusive:
            value, grade = None, "?"
        rows.append({**r, "findings": f, "score": value, "grade": grade, "inconclusive": inconclusive})
    return rows


def _gate(rows: list[dict], threshold: int, allow_inconclusive: bool) -> int:
    """Exit code for --fail-under: 2 = score too low, 3 = something could not be assessed."""
    # For inconclusive rows the findings we do have give an upper bound on the score.
    if any(r["reachable"] and score(r["findings"])[0] < threshold for r in rows):
        return 2
    if not allow_inconclusive and any(r["inconclusive"] for r in rows):
        return 3
    return 0


def _table(rows: list[dict], verbose: bool) -> str:
    lines = [f"{'TARGET':<34}{'GRADE':<7}{'SCORE':<7}{'TLS':<9}{'PQ KEY EXCHANGE':<24}CERTIFICATE"]
    for r in rows:
        if not r["reachable"]:
            lines.append(f"{r['target']:<34}{'-':<7}{'-':<7}{'-':<9}{'unreachable':<24}{r['error'] or ''}")
            continue
        cert = r.get("certificate")
        cert_s = (
            f"{cert['public_key']['label']} ({cert['quantum_status']}), {cert['days_until_expiry']}d left"
            if cert
            else "-"
        )
        pq = ", ".join(r["pq_kex_groups"]) or "none"
        if not r["pq_kex_groups"] and any(f["id"] == "PQ-KEX-INCONCLUSIVE" for f in r["findings"]):
            pq = "unknown"
        tls = ((r["negotiated"] or {}).get("version") or "?").replace("TLSv", "")
        value = "-" if r["score"] is None else r["score"]
        lines.append(f"{r['target']:<34}{r['grade']:<7}{value:<7}{tls:<9}{pq:<24}{cert_s}")
        if verbose:
            for f in sorted(r["findings"], key=lambda x: SEVERITY_ORDER.index(x["severity"])):
                lines.append(f"    [{f['severity'].upper()}] {f['title']}: {f['detail']}")
                if f["recommendation"]:
                    lines.append(f"        fix: {f['recommendation']}")
    ok = [r for r in rows if r["reachable"]]
    pq_n = sum(1 for r in ok if r["pq_kex_supported"])
    lines.append(f"\n{len(rows)} target(s), {len(ok)} reachable, {pq_n} with post-quantum key exchange.")
    return "\n".join(lines)


def _markdown(rows: list[dict]) -> str:
    out = [
        "# Post-quantum readiness report",
        "",
        "| Target | Grade | Score | TLS | PQ key exchange | Certificate |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        if not r["reachable"]:
            out.append(f"| {r['target']} | - | - | - | unreachable | {r['error']} |")
            continue
        c = r.get("certificate")
        out.append(
            f"| {r['target']} | {r['grade']} | {'-' if r['score'] is None else r['score']} | "
            f"{(r['negotiated'] or {}).get('version') or '?'} | "
            f"{', '.join(r['pq_kex_groups']) or ('unknown' if r['inconclusive'] else 'none')} | "
            f"{c['public_key']['label'] + ' / ' + c['signature_algorithm'] if c else '-'} |"
        )
    out += ["", "## Findings", ""]
    for r in rows:
        if r["findings"]:
            out.append(f"### {r['target']}")
            for f in r["findings"]:
                out.append(f"- **{f['severity']}** {f['title']}. {f['detail']} Fix: {f['recommendation']}")
            out.append("")
    return "\n".join(out)


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        print(text)


def _tls_options(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--profile",
        choices=["public", "internal"],
        default="public",
        help="public: no PQ certs exist yet so cert findings stay low; internal: you can migrate certs now",
    )
    p.add_argument(
        "--data-lifetime-years",
        type=float,
        default=None,
        help="how long the data must stay secret; enables the Mosca-inequality escalation",
    )
    p.add_argument("--crqc-years", type=float, default=10, help="assumed years until a quantum computer breaks RSA/ECC")
    p.add_argument("--migration-years", type=float, default=5, help="years your org needs to migrate")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqscan", description="Post-quantum cryptography readiness scanner")
    ap.add_argument("--version", action="version", version=f"pqscan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("tls", help="scan TLS endpoints (host, host:port, URL)")
    t.add_argument("targets", nargs="*")
    t.add_argument("-f", "--file", help="file with one target per line")
    t.add_argument("--format", choices=["table", "json", "cbom", "md"], default="table")
    t.add_argument("-o", "--out")
    t.add_argument("-v", "--verbose", action="store_true")
    t.add_argument("--timeout", type=float, default=5.0)
    t.add_argument(
        "--fail-under",
        type=int,
        default=None,
        help="CI gate: exit 2 if any score is below this, 3 if any target could not be fully assessed",
    )
    t.add_argument("--allow-inconclusive", action="store_true", help="with --fail-under: do not exit 3")
    _tls_options(t)

    c = sub.add_parser("certs", help="scan certificate files (PEM/DER) in a path")
    c.add_argument("path")
    c.add_argument("--format", choices=["table", "json", "cbom"], default="table")
    c.add_argument("-o", "--out")
    c.add_argument("--profile", choices=["public", "internal"], default="internal")

    s = sub.add_parser("code", help="heuristic scan of source/config for RSA/ECC usage")
    s.add_argument("path")
    s.add_argument("--format", choices=["table", "json"], default="table")
    s.add_argument("-o", "--out")

    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # legacy Windows code pages cannot print every character
            stream.reconfigure(errors="replace")
    try:
        return _run(ap, args)
    except OSError as exc:  # missing input path, unwritable output file
        print(f"pqscan: error: {exc}", file=sys.stderr)
        return 1


def _run(ap: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.cmd == "tls":
        targets = _targets(args)
        if not targets:
            ap.error("give at least one target or --file")
        rows = _analyze_tls(scan_targets(targets, args.timeout), args)
        if args.format == "json":
            _emit(json.dumps(rows, indent=2), args.out)
        elif args.format == "cbom":
            _emit(json.dumps(build_cbom(rows, []), indent=2), args.out)
        elif args.format == "md":
            _emit(_markdown(rows), args.out)
        else:
            _emit(_table(rows, args.verbose), args.out)
        if args.fail_under is not None:
            return _gate(rows, args.fail_under, args.allow_inconclusive)
        return 0

    if args.cmd == "certs":
        certs = scan_cert_files(args.path)
        good = [x for x in certs if "error" not in x]
        for x in good:
            x["findings"] = cert_findings(x, args.profile)
        if args.format == "json":
            _emit(json.dumps(certs, indent=2), args.out)
        elif args.format == "cbom":
            _emit(json.dumps(build_cbom([], good), indent=2), args.out)
        else:
            lines = [f"{'FILE':<42}{'KEY':<18}{'SIGNATURE':<26}{'QUANTUM':<12}EXPIRES IN"]
            for x in good:
                lines.append(
                    f"{x['file'][-40:]:<42}{x['public_key']['label']:<18}"
                    f"{str(x['signature_algorithm']):<26}{x['quantum_status']:<12}{x['days_until_expiry']}d"
                )
            vuln = sum(1 for x in good if x["quantum_status"] == "vulnerable")
            bad = [x for x in certs if "error" in x]
            if bad:
                lines.append("\nCould not parse:")
                lines += [f"  {x['file']}: {x['error'][:100]}" for x in bad]
            lines.append(f"\n{len(good)} certificate(s), {vuln} quantum-vulnerable, {len(bad)} file(s) not parsed.")
            _emit("\n".join(lines), args.out)
        return 0

    findings = scan_code(args.path)
    if args.format == "json":
        _emit(json.dumps(findings, indent=2), args.out)
    else:
        lines = [
            f"{f['severity'].upper():<8}{f['id']:<18}{f['file']}:{f['line']}  {f['snippet'][:70]}"
            + (" [redacted]" if f.get("redacted") else "")
            for f in findings
        ]
        lines.append(f"\n{len(findings)} potential finding(s) (heuristic; review manually). Worst: {worst(findings)}")
        _emit("\n".join(lines), args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
