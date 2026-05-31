"""Log processing utilities"""
import re
import json
from typing import List, Dict, Any
from datetime import datetime

class LogProcessor:
    """Process various log formats"""
    
    @staticmethod
    def process_syslog(line: str) -> Dict[str, Any]:
        """Parse syslog format"""
        # Standard syslog format: timestamp hostname tag[pid]: message
        pattern = r'([A-Za-z]+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+)\s*:\s*(.*)'
        match = re.match(pattern, line)
        
        if match:
            return {
                'timestamp': match.group(1),
                'hostname': match.group(2),
                'tag': match.group(3),
                'message': match.group(4),
                'raw': line
            }
        return {'raw': line, 'message': line}
    
    @staticmethod
    def process_windows_event(line: str) -> Dict[str, Any]:
        """Parse Windows Event Log format"""
        # Simplified Windows Event Log parsing
        parts = line.split('\t')
        
        if len(parts) >= 5:
            return {
                'timestamp': parts[0] if len(parts) > 0 else '',
                'log_name': parts[1] if len(parts) > 1 else '',
                'event_id': parts[2] if len(parts) > 2 else '',
                'level': parts[3] if len(parts) > 3 else '',
                'message': '\t'.join(parts[4:]) if len(parts) > 4 else '',
                'raw': line
            }
        return {'raw': line, 'message': line}
    
    @staticmethod
    def process_apache_log(line: str) -> Dict[str, Any]:
        """Parse Apache access log format (Combined Log Format)"""
        # Pattern: IP - - [timestamp] "METHOD URL PROTOCOL" status size "referer" "user-agent"
        pattern = r'(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"'
        match = re.match(pattern, line)
        
        if match:
            return {
                'source_ip': match.group(1),
                'timestamp': match.group(2),
                'method': match.group(3),
                'url': match.group(4),
                'protocol': match.group(5),
                'status': int(match.group(6)),
                'size': int(match.group(7)),
                'referer': match.group(8),
                'user_agent': match.group(9),
                'raw': line
            }
        return {'raw': line, 'message': line}
    
    @staticmethod
    def process_nginx_log(line: str) -> Dict[str, Any]:
        """Parse Nginx access log format"""
        # Similar to Apache but slightly different format
        pattern = r'(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"'
        match = re.match(pattern, line)
        
        if match:
            return {
                'source_ip': match.group(1),
                'timestamp': match.group(2),
                'method': match.group(3),
                'url': match.group(4),
                'protocol': match.group(5),
                'status': int(match.group(6)),
                'size': int(match.group(7)),
                'referer': match.group(8),
                'user_agent': match.group(9),
                'raw': line
            }
        return {'raw': line, 'message': line}
    
    @staticmethod
    def process_json_log(line: str) -> Dict[str, Any]:
        """Parse JSON log format"""
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            return {'raw': line, 'message': line}
    
    @staticmethod
    def detect_log_type(sample: str) -> str:
        """Detect log type from sample"""
        if re.search(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}', sample):
            try:
                json.loads(sample)
                return 'json'
            except:
                pass
        
        if re.search(r'\[.*\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\]', sample):
            return 'apache' if 'HTTP/' in sample else 'nginx'
        
        if re.search(r'\t.*\t.*\t.*Event', sample):
            return 'windows_event'
        
        if re.search(r'^[A-Za-z]+\s+\d+\s+\d{2}:\d{2}:\d{2}', sample):
            return 'syslog'
        
        try:
            json.loads(sample)
            return 'json'
        except:
            pass
        
        return 'unknown'
    
    @staticmethod
    def process_log_line(line: str, log_type: str = None) -> Dict[str, Any]:
        """Process a single log line, auto-detecting format if needed"""
        if not line.strip():
            return {}
        
        if log_type is None:
            log_type = LogProcessor.detect_log_type(line)
        
        processors = {
            'syslog': LogProcessor.process_syslog,
            'windows_event': LogProcessor.process_windows_event,
            'apache': LogProcessor.process_apache_log,
            'nginx': LogProcessor.process_nginx_log,
            'json': LogProcessor.process_json_log,
        }
        
        processor = processors.get(log_type, LogProcessor.process_json_log)
        return processor(line)
