"""Log Parser Engine - parses logs and extracts IOCs"""
import json
from typing import List, Dict, Any, Optional
from pathlib import Path
from soar_lite.utils import LogProcessor, extract_iocs

class LogParserEngine:
    """Parse logs from various sources and extract IOCs"""
    
    def __init__(self):
        """Initialize Log Parser Engine"""
        self.logs = []
        self.extracted_iocs = {}
    
    def parse_file(self, file_path: str, log_type: Optional[str] = None) -> Dict[str, Any]:
        """Parse a log file and extract IOCs"""
        path = Path(file_path)
        
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {file_path}")
        
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        
        return self.parse_lines(lines, log_type)
    
    def parse_lines(self, lines: List[str], log_type: Optional[str] = None) -> Dict[str, Any]:
        """Parse log lines and extract IOCs"""
        self.logs = []
        self.extracted_iocs = {
            'ips': set(),
            'domains': set(),
            'hashes_md5': set(),
            'hashes_sha1': set(),
            'hashes_sha256': set(),
            'urls': set(),
            'user_agents': set()
        }
        
        # Auto-detect log type if not provided
        if log_type is None and lines:
            log_type = LogProcessor.detect_log_type(lines[0])
        
        for line in lines:
            if not line.strip():
                continue
            
            # Process log line
            try:
                processed_log = LogProcessor.process_log_line(line, log_type)
                self.logs.append(processed_log)
                
                # Extract IOCs from the log line
                iocs = extract_iocs(line)
                for ioc_type, values in iocs.items():
                    if ioc_type in self.extracted_iocs:
                        self.extracted_iocs[ioc_type].update(values)
            except Exception as e:
                # Log parsing error but continue processing
                self.logs.append({
                    'raw': line,
                    'error': str(e)
                })
        
        # Convert sets to lists for output
        result_iocs = {
            k: sorted(list(v)) for k, v in self.extracted_iocs.items() if v
        }
        
        return {
            'total_logs': len(self.logs),
            'parsed_logs': len([l for l in self.logs if 'error' not in l]),
            'extracted_iocs': result_iocs,
            'ioc_summary': {
                'total_iocs': sum(len(v) for v in result_iocs.values()),
                'by_type': {k: len(v) for k, v in result_iocs.items()}
            }
        }
    
    def parse_text(self, text: str, log_type: Optional[str] = None) -> Dict[str, Any]:
        """Parse text input and extract IOCs"""
        lines = text.split('\n')
        return self.parse_lines(lines, log_type)
    
    def get_logs(self) -> List[Dict[str, Any]]:
        """Get all parsed logs"""
        return self.logs
    
    def get_iocs(self) -> Dict[str, List[str]]:
        """Get extracted IOCs"""
        return {
            k: sorted(list(v)) for k, v in self.extracted_iocs.items() if v
        }
    
    def export_json(self) -> str:
        """Export parsing results as JSON"""
        return json.dumps({
            'logs': self.logs,
            'iocs': self.get_iocs()
        }, indent=2, default=str)
