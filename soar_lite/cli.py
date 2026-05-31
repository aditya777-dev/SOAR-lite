"""Main CLI interface for SOAR Lite"""
import click
import sys
import json
from pathlib import Path
from soar_lite.engines import LogParserEngine, IOCEnrichmentEngine
from soar_lite.config import get_config

@click.group()
def cli():
    """SOAR Lite - Security Orchestration, Automation and Response CLI"""
    pass

@cli.command()
@click.option('--file', '-f', type=click.Path(exists=True), help='Log file to parse')
@click.option('--type', '-t', type=click.Choice(['syslog', 'windows_event', 'apache', 'nginx', 'json']), help='Log type (auto-detected if not specified)')
@click.option('--output', '-o', type=click.Path(), help='Output file for IOCs')
def parse(file, type, output):
    """Parse logs and extract IOCs"""
    try:
        parser = LogParserEngine()
        
        if file:
            click.echo(f"[*] Parsing log file: {file}")
            result = parser.parse_file(file, type)
        else:
            click.echo("[*] Enter log text (Ctrl+D to finish):")
            lines = []
            try:
                while True:
                    line = input()
                    lines.append(line)
            except EOFError:
                pass
            
            result = parser.parse_lines(lines, type)
        
        # Display results
        click.echo("\n[+] Parsing Complete")
        click.echo(f"[+] Total logs processed: {result['total_logs']}")
        click.echo(f"[+] Successfully parsed: {result['parsed_logs']}")
        click.echo(f"[+] Total IOCs extracted: {result['ioc_summary']['total_iocs']}")
        
        if result['extracted_iocs']:
            click.echo("\n[+] IOCs by Type:")
            for ioc_type, iocs in result['extracted_iocs'].items():
                click.echo(f"  {ioc_type}: {len(iocs)}")
                for ioc in iocs[:5]:  # Show first 5
                    click.echo(f"    - {ioc}")
                if len(iocs) > 5:
                    click.echo(f"    ... and {len(iocs) - 5} more")
        
        # Save to file if specified
        if output:
            with open(output, 'w') as f:
                json.dump(result['extracted_iocs'], f, indent=2)
            click.echo(f"\n[+] IOCs saved to: {output}")
    
    except Exception as e:
        click.echo(f"[!] Error: {str(e)}", err=True)
        sys.exit(1)

@cli.command()
@click.option('--iocs', '-i', type=click.Path(exists=True), help='JSON file with IOCs')
@click.option('--output', '-o', type=click.Path(), help='Output file for threat report')
@click.option('--format', '-f', type=click.Choice(['json', 'text']), default='text', help='Output format')
def enrich(iocs, output, format):
    """Enrich IOCs with threat intelligence"""
    try:
        enricher = IOCEnrichmentEngine()
        
        if not iocs:
            click.echo("[!] Please provide IOCs file with --iocs option", err=True)
            sys.exit(1)
        
        # Load IOCs
        with open(iocs, 'r') as f:
            iocs_data = json.load(f)
        
        click.echo("[*] Starting IOC enrichment...")
        report = enricher.enrich(iocs_data)
        
        # Display summary
        click.echo("\n[+] Enrichment Complete")
        summary = report.get('summary', {})
        click.echo(f"[+] Total IOCs enriched: {summary.get('total_iocs', 0)}")
        
        severity_dist = summary.get('severity_distribution', {})
        click.echo("\n[+] Severity Distribution:")
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            count = severity_dist.get(severity, 0)
            if count > 0:
                click.echo(f"  {severity.upper()}: {count}")
        
        # Save report
        if output:
            if format == 'json':
                content = enricher.export_report_json()
            else:
                content = enricher.export_report_txt()
            
            with open(output, 'w') as f:
                f.write(content)
            click.echo(f"\n[+] Report saved to: {output}")
        else:
            # Display report if no output file
            if format == 'json':
                click.echo(enricher.export_report_json())
            else:
                click.echo(enricher.export_report_txt())
    
    except Exception as e:
        click.echo(f"[!] Error: {str(e)}", err=True)
        sys.exit(1)

@cli.command()
@click.option('--file', '-f', type=click.Path(exists=True), help='Log file to parse')
@click.option('--type', '-t', type=click.Choice(['syslog', 'windows_event', 'apache', 'nginx', 'json']), help='Log type')
@click.option('--output', '-o', type=click.Path(), help='Output file for threat report')
def analyze(file, type, output):
    """Analyze logs end-to-end (parse + enrich)"""
    try:
        if not file:
            click.echo("[!] Please provide log file with --file option", err=True)
            sys.exit(1)
        
        # Step 1: Parse logs
        click.echo("[*] Step 1: Parsing logs...")
        parser = LogParserEngine()
        parse_result = parser.parse_file(file, type)
        
        click.echo(f"[+] Parsed {parse_result['total_logs']} logs")
        click.echo(f"[+] Extracted {parse_result['ioc_summary']['total_iocs']} IOCs")
        
        extracted_iocs = parse_result['extracted_iocs']
        if not extracted_iocs:
            click.echo("[!] No IOCs found in logs")
            return
        
        # Step 2: Enrich IOCs
        click.echo("\n[*] Step 2: Enriching IOCs...")
        enricher = IOCEnrichmentEngine()
        threat_report = enricher.enrich(extracted_iocs)
        
        # Display results
        click.echo("\n[+] Analysis Complete")
        summary = threat_report.get('summary', {})
        click.echo(f"[+] Total IOCs enriched: {summary.get('total_iocs', 0)}")
        
        severity_dist = summary.get('severity_distribution', {})
        click.echo("\n[+] Threat Summary:")
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            count = severity_dist.get(severity, 0)
            if count > 0:
                click.echo(f"  {severity.upper()}: {count}")
        
        # Save report
        report_content = enricher.export_report_txt()
        if output:
            with open(output, 'w') as f:
                f.write(report_content)
            click.echo(f"\n[+] Report saved to: {output}")
        else:
            click.echo("\n" + report_content)
    
    except Exception as e:
        click.echo(f"[!] Error: {str(e)}", err=True)
        sys.exit(1)

@cli.command()
def config():
    """Show configuration"""
    cfg = get_config()
    click.echo("SOAR Lite Configuration:")
    click.echo(f"  VIRUSTOTAL_API_KEY: {'*' * 10 if cfg.VIRUSTOTAL_API_KEY else 'Not set'}")
    click.echo(f"  ABUSEIPDB_API_KEY: {'*' * 10 if cfg.ABUSEIPDB_API_KEY else 'Not set'}")
    click.echo(f"  SHODAN_API_KEY: {'*' * 10 if cfg.SHODAN_API_KEY else 'Not set'}")
    click.echo(f"  ALIENTVAULT_API_KEY: {'*' * 10 if cfg.ALIENTVAULT_API_KEY else 'Not set'}")
    click.echo(f"\nAPI Timeout: {cfg.API_TIMEOUT}s")
    click.echo(f"Batch Size: {cfg.BATCH_SIZE}")

if __name__ == '__main__':
    cli()
