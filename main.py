#!/usr/bin/env python3
"""
SOAR Lite - Security Orchestration, Automation and Response
CLI entry point.
"""
import argparse
import sys
import os
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="soar-lite",
        description="SOAR Lite - Log parsing and IOC enrichment platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Parse a log file and extract IOCs (no enrichment)
  python main.py parse auth.log

  # Parse multiple files
  python main.py parse auth.log access.log windows.xml

  # Parse and enrich IOCs (requires API keys in .env)
  python main.py enrich auth.log --providers virustotal abuseipdb

  # Full pipeline: parse + enrich + save reports
  python main.py run auth.log --output-json report.json --output-txt report.txt

  # Parse a specific format
  python main.py parse mylog.txt --format syslog
""",
    )

    sub = p.add_subparsers(dest="command", required=True)

    # --- parse subcommand ---
    parse_cmd = sub.add_parser("parse", help="Parse log files and extract IOCs")
    parse_cmd.add_argument("files", nargs="+", help="Log file(s) to parse")
    parse_cmd.add_argument("--format", choices=["syslog", "windows_event", "apache_nginx", "json_log"],
                           help="Force a specific log format (auto-detected by default)")
    parse_cmd.add_argument("--include-private", action="store_true",
                           help="Include private/loopback IPs in IOC extraction")
    parse_cmd.add_argument("--output-json", metavar="PATH", help="Save parsed IOCs to JSON file")
    parse_cmd.add_argument("--no-color", action="store_true", help="Disable colored output")

    # --- enrich subcommand ---
    enrich_cmd = sub.add_parser("enrich", help="Parse + enrich IOCs via threat intelligence APIs")
    enrich_cmd.add_argument("files", nargs="+", help="Log file(s) to parse and enrich")
    enrich_cmd.add_argument("--providers", nargs="+",
                            choices=["virustotal", "abuseipdb", "shodan", "alienvault"],
                            help="Providers to use (default: all configured)")
    enrich_cmd.add_argument("--format", choices=["syslog", "windows_event", "apache_nginx", "json_log"])
    enrich_cmd.add_argument("--include-private", action="store_true")
    enrich_cmd.add_argument("--no-color", action="store_true")

    # --- run subcommand (full pipeline) ---
    run_cmd = sub.add_parser("run", help="Full pipeline: parse + enrich + report")
    run_cmd.add_argument("files", nargs="+", help="Log file(s) to process")
    run_cmd.add_argument("--providers", nargs="+",
                         choices=["virustotal", "abuseipdb", "shodan", "alienvault"])
    run_cmd.add_argument("--format", choices=["syslog", "windows_event", "apache_nginx", "json_log"])
    run_cmd.add_argument("--include-private", action="store_true")
    run_cmd.add_argument("--output-json", metavar="PATH", help="Save JSON report to file")
    run_cmd.add_argument("--output-txt", metavar="PATH", help="Save text report to file")
    run_cmd.add_argument("--no-color", action="store_true")

    # --- providers subcommand ---
    sub.add_parser("providers", help="List configured/available providers")

    return p


def cmd_parse(args) -> None:
    from soar_lite.parser.engine import LogParserEngine
    from soar_lite.report.generator import ReportGenerator
    import json

    engine = LogParserEngine(exclude_private_ips=not args.include_private)
    results = []
    for f in args.files:
        try:
            result = engine.parse_file(f)
            if hasattr(args, "format") and args.format:
                result = engine.parse_text(
                    Path(f).read_text(encoding="utf-8", errors="replace"),
                    source=f, hint=args.format
                )
            results.append(result)
        except FileNotFoundError as e:
            print(f"[ERROR] {e}", file=sys.stderr)

    reporter = ReportGenerator(use_color=not args.no_color)
    reporter.generate_console_report(results, [], title="SOAR Lite - Parse Results")

    if hasattr(args, "output_json") and args.output_json:
        reporter.generate_json_report(results, [], output_path=args.output_json)


def cmd_enrich(args) -> None:
    from soar_lite.parser.engine import LogParserEngine
    from soar_lite.enrichment.engine import EnrichmentEngine
    from soar_lite.report.generator import ReportGenerator

    engine = LogParserEngine(exclude_private_ips=not args.include_private)
    results = []
    for f in args.files:
        try:
            results.append(engine.parse_file(f))
        except FileNotFoundError as e:
            print(f"[ERROR] {e}", file=sys.stderr)

    providers = args.providers if hasattr(args, "providers") and args.providers else None
    enricher = EnrichmentEngine(providers=providers)

    if not enricher.active_providers:
        print("[WARNING] No enrichment providers configured. Add API keys to .env file.")
        print("          Copy .env.example to .env and fill in your API keys.")
    else:
        print(f"[INFO] Active providers: {', '.join(enricher.active_providers)}")

    # Merge all IOCs
    from soar_lite.parser.extractors.ioc import IOCSet
    all_iocs = IOCSet()
    for r in results:
        all_iocs.merge(r.iocs)

    print(f"[INFO] Enriching {all_iocs.total} unique IOCs ...")
    enrichment_results = enricher.enrich_ioc_set(all_iocs)

    reporter = ReportGenerator(use_color=not args.no_color)
    reporter.generate_console_report(results, enrichment_results)


def cmd_run(args) -> None:
    from soar_lite.parser.engine import LogParserEngine
    from soar_lite.enrichment.engine import EnrichmentEngine
    from soar_lite.report.generator import ReportGenerator
    from soar_lite.parser.extractors.ioc import IOCSet

    engine = LogParserEngine(exclude_private_ips=not args.include_private)
    parse_results = []
    for f in args.files:
        try:
            parse_results.append(engine.parse_file(f))
        except FileNotFoundError as e:
            print(f"[ERROR] {e}", file=sys.stderr)

    providers = args.providers if args.providers else None
    enricher = EnrichmentEngine(providers=providers)

    if enricher.active_providers:
        print(f"[INFO] Active providers: {', '.join(enricher.active_providers)}")
        all_iocs = IOCSet()
        for r in parse_results:
            all_iocs.merge(r.iocs)
        print(f"[INFO] Enriching {all_iocs.total} unique IOCs ...")
        enrichment_results = enricher.enrich_ioc_set(all_iocs)
    else:
        print("[WARNING] No API keys found. Running parse-only mode.")
        enrichment_results = []

    reporter = ReportGenerator(use_color=not args.no_color)
    reporter.generate_console_report(parse_results, enrichment_results)

    if args.output_json:
        reporter.generate_json_report(parse_results, enrichment_results, output_path=args.output_json)
    if args.output_txt:
        reporter.generate_text_report(parse_results, enrichment_results, output_path=args.output_txt)


def cmd_providers(_args) -> None:
    from config import Config
    print("\n[SOAR Lite] Configured Providers")
    print(f"  VirusTotal  : {'CONFIGURED' if Config.has_virustotal() else 'NOT SET'}")
    print(f"  AbuseIPDB   : {'CONFIGURED' if Config.has_abuseipdb() else 'NOT SET'}")
    print(f"  Shodan      : {'CONFIGURED' if Config.has_shodan() else 'NOT SET'}")
    print(f"  AlienVault  : {'CONFIGURED' if Config.has_alienvault() else 'NOT SET'}")
    available = Config.available_providers()
    print(f"\n  Active: {', '.join(available) if available else 'None (add keys to .env)'}\n")


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "parse": cmd_parse,
        "enrich": cmd_enrich,
        "run": cmd_run,
        "providers": cmd_providers,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
