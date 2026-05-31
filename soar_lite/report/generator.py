import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from pathlib import Path

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    _HAS_COLOR = True
except ImportError:
    _HAS_COLOR = False

try:
    from tabulate import tabulate
    _HAS_TABULATE = True
except ImportError:
    _HAS_TABULATE = False


_THREAT_COLORS = {
    "HIGH":   "\033[91m",  # red
    "MEDIUM": "\033[93m",  # yellow
    "LOW":    "\033[94m",  # blue
    "CLEAN":  "\033[92m",  # green
}
_RESET = "\033[0m"


def _color(text: str, level: str, use_color: bool) -> str:
    if not use_color:
        return text
    c = _THREAT_COLORS.get(level, "")
    return f"{c}{text}{_RESET}"


class ReportGenerator:
    """Generates threat reports in multiple formats (console, JSON, text)."""

    def __init__(self, use_color: bool = True):
        self.use_color = use_color and _HAS_COLOR

    def generate_console_report(
        self,
        parse_results: List[Any],
        enrichment_results: List[Any],
        title: str = "SOAR Lite Threat Report",
    ) -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sep = "=" * 70

        print(f"\n{sep}")
        print(f"  {title}")
        print(f"  Generated: {now}")
        print(sep)

        # --- Parse Summary ---
        print("\n[LOG PARSE SUMMARY]")
        total_records = sum(r.record_count for r in parse_results)
        print(f"  Files processed : {len(parse_results)}")
        print(f"  Total records   : {total_records}")
        for pr in parse_results:
            print(f"    {pr.source!r:<40} format={pr.format_name:<16} records={pr.record_count}")

        # --- IOC Summary ---
        all_ips      = set()
        all_domains  = set()
        all_hashes   = set()
        all_urls     = set()
        all_uas      = set()
        for pr in parse_results:
            all_ips.update(pr.iocs.ips)
            all_domains.update(pr.iocs.domains)
            all_hashes.update(pr.iocs.hashes)
            all_urls.update(pr.iocs.urls)
            all_uas.update(pr.iocs.user_agents)

        print("\n[IOC EXTRACTION SUMMARY]")
        print(f"  IPs          : {len(all_ips)}")
        print(f"  Domains      : {len(all_domains)}")
        print(f"  Hashes       : {len(all_hashes)}")
        print(f"  URLs         : {len(all_urls)}")
        print(f"  User Agents  : {len(all_uas)}")

        if all_uas:
            print("\n  User Agents found:")
            for ua in sorted(all_uas)[:10]:
                print(f"    {ua[:100]}")

        # --- Enrichment Results ---
        if not enrichment_results:
            print("\n[ENRICHMENT] No enrichment performed (no API keys configured).")
            print(sep)
            return

        high   = [r for r in enrichment_results if r.threat_level == "HIGH"]
        medium = [r for r in enrichment_results if r.threat_level == "MEDIUM"]
        low    = [r for r in enrichment_results if r.threat_level == "LOW"]
        clean  = [r for r in enrichment_results if r.threat_level == "CLEAN"]

        print(f"\n[ENRICHMENT SUMMARY]")
        print(f"  IOCs enriched : {len(enrichment_results)}")
        print(f"  {_color('HIGH   ', 'HIGH', self.use_color)}: {len(high)}")
        print(f"  {_color('MEDIUM ', 'MEDIUM', self.use_color)}: {len(medium)}")
        print(f"  {_color('LOW    ', 'LOW', self.use_color)}: {len(low)}")
        print(f"  {_color('CLEAN  ', 'CLEAN', self.use_color)}: {len(clean)}")

        # Detailed findings table
        rows = []
        for r in enrichment_results:
            level_str = _color(r.threat_level, r.threat_level, self.use_color)
            providers = ", ".join(
                f.get("provider", "?") for f in r.findings if "error" not in f
            )
            rows.append([
                r.ioc_type.upper(),
                r.ioc[:50],
                level_str,
                f"{r.max_score:.2f}",
                providers or "-",
            ])

        if rows:
            headers = ["Type", "IOC", "Threat Level", "Score", "Providers"]
            if _HAS_TABULATE:
                print("\n[ENRICHMENT DETAILS]")
                print(tabulate(rows, headers=headers, tablefmt="simple"))
            else:
                print(f"\n[ENRICHMENT DETAILS]")
                print(f"  {'Type':<8} {'IOC':<52} {'Level':<10} {'Score':<7} Providers")
                print(f"  {'-'*8} {'-'*52} {'-'*10} {'-'*7} {'-'*20}")
                for row in rows:
                    print(f"  {row[0]:<8} {row[1]:<52} {row[2]:<10} {row[3]:<7} {row[4]}")

        # --- High/Medium threats detail ---
        if high or medium:
            print("\n[THREAT DETAILS - HIGH/MEDIUM]")
            for r in high + medium:
                level_str = _color(f"[{r.threat_level}]", r.threat_level, self.use_color)
                print(f"\n  {level_str} {r.ioc_type.upper()} {r.ioc}")
                for f in r.findings:
                    if f.get("malicious") or (f.get("score", 0) or 0) > 0.1:
                        pname = f.get("provider", "?")
                        score = f.get("score", "N/A")
                        country = f.get("country", "")
                        extra = []
                        if country: extra.append(f"country={country}")
                        if f.get("total_reports"): extra.append(f"reports={f['total_reports']}")
                        if f.get("vulns"): extra.append(f"vulns={f['vulns'][:3]}")
                        if f.get("tags"): extra.append(f"tags={f['tags'][:3]}")
                        detail = " | ".join(extra)
                        print(f"    {pname:>12}: score={score} {detail}")

        print(f"\n{sep}\n")

    def generate_json_report(
        self,
        parse_results: List[Any],
        enrichment_results: List[Any],
        output_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "parse_results": [pr.to_dict() for pr in parse_results],
            "enrichment": {
                "total": len(enrichment_results),
                "summary": {
                    "HIGH": sum(1 for r in enrichment_results if r.threat_level == "HIGH"),
                    "MEDIUM": sum(1 for r in enrichment_results if r.threat_level == "MEDIUM"),
                    "LOW": sum(1 for r in enrichment_results if r.threat_level == "LOW"),
                    "CLEAN": sum(1 for r in enrichment_results if r.threat_level == "CLEAN"),
                },
                "results": [r.to_dict() for r in enrichment_results],
            },
        }
        if output_path:
            Path(output_path).write_text(
                json.dumps(report, indent=2, default=str), encoding="utf-8"
            )
            print(f"[INFO] JSON report written to: {output_path}")
        return report

    def generate_text_report(
        self,
        parse_results: List[Any],
        enrichment_results: List[Any],
        output_path: str,
    ) -> None:
        lines = []
        lines.append("SOAR LITE THREAT REPORT")
        lines.append(f"Generated: {datetime.now(timezone.utc).isoformat()}")
        lines.append("=" * 70)

        lines.append("\nPARSE SUMMARY")
        for pr in parse_results:
            lines.append(f"  {pr.source} | format={pr.format_name} | records={pr.record_count}")
            d = pr.iocs.to_dict()
            for key, vals in d.items():
                if vals:
                    lines.append(f"    {key}: {', '.join(vals[:10])}")

        lines.append("\nENRICHMENT RESULTS")
        for r in enrichment_results:
            lines.append(f"  [{r.threat_level}] {r.ioc_type.upper()} {r.ioc} score={r.max_score:.2f}")
            for f in r.findings:
                if "error" not in f:
                    lines.append(f"    provider={f.get('provider')} malicious={f.get('malicious')}")

        Path(output_path).write_text("\n".join(lines), encoding="utf-8")
        print(f"[INFO] Text report written to: {output_path}")
