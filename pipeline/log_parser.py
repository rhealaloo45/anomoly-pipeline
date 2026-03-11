import re

SYSLOG_RE = re.compile(
    r'^"?<(\d+)>\s*([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\[:]+)(?:\[(\d+)\])?:\s+(.*)$'
)

NUMERIC_RE = re.compile(r'"?\s+(\d{3})\s+(\d+|-)(?:\s+(\d+|-))?(?:\s+(\d+|-))?(?=\s|$|")')

def parse_log_line(line):
    line = line.strip()
    if line.startswith('"') and line.endswith('"'):
        line = line[1:-1].replace('""', '"')
        
    m = SYSLOG_RE.match(line)
    if not m:
        return None
        
    try:
        syslog_priority = int(m.group(1))
        syslog_timestamp = m.group(2)
        server_name = m.group(3)
        process = m.group(4)
        pid = m.group(5)
        
        remainder = m.group(6)
        
        b_start = remainder.find('[')
        b_end = remainder.find(']', b_start)
        if b_start == -1 or b_end == -1:
            return None
            
        pre_bracket = remainder[:b_start].replace('--', ' ').strip()
        tokens = [t for t in pre_bracket.split() if t != '-']
        
        source_ip = tokens[0] if len(tokens) > 0 else None
        dest_ip = tokens[1] if len(tokens) > 1 else None
        source_port = None
        vhost = None
        
        if len(tokens) == 4:
            source_port = tokens[2]
            vhost = tokens[3]
        elif len(tokens) >= 3:
            vhost = tokens[2]
            
        timestamp_part = remainder[b_start+1:b_end].strip()
        timestamp_part = re.sub(r'\s+(\d{4})$', r' +\1', timestamp_part)
        ts_parts = timestamp_part.split(' ', 1)
        log_timestamp = ts_parts[0]
        tz_offset = ts_parts[1] if len(ts_parts) > 1 else '+0000'
        
        post_bracket = remainder[b_end+1:].strip()
        
        matches = list(NUMERIC_RE.finditer(post_bracket))
        if not matches:
            return None
            
        m_num = matches[-1]
        
        status_code = int(m_num.group(1))
        bytes_transf_str = m_num.group(2)
        bytes_transferred = int(bytes_transf_str) if bytes_transf_str != '-' else 0
        
        response_time_str = m_num.group(3)
        response_time_ms = int(response_time_str) if (response_time_str and response_time_str != '-') else 0
        
        request_str = post_bracket[:m_num.start()].strip()
        if request_str.startswith('"'):
            request_str = request_str[1:]
            
        trailer = post_bracket[m_num.end():].strip()
        qs = re.findall(r'"(.*?)"', trailer)
        
        referer = qs[0] if len(qs) > 0 else "-"
        user_agent = qs[1] if len(qs) > 1 else "-"
        
        if len(qs) == 0:
            parts = trailer.split()
            referer = parts[0] if len(parts) > 0 else "-"
            user_agent = parts[1] if len(parts) > 1 else "-"

        req_parts = request_str.split(' ')
        http_method = req_parts[0] if len(req_parts) > 0 else "UNKNOWN"
        
        if len(req_parts) > 2 and req_parts[-1].startswith('HTTP/'):
            http_version = req_parts[-1]
            url_full = ' '.join(req_parts[1:-1])
        else:
            http_version = "HTTP/1.0"
            url_full = ' '.join(req_parts[1:]) if len(req_parts) > 1 else ""
            
        if '?' in url_full:
            url_path, query_string = url_full.split('?', 1)
        else:
            url_path = url_full
            query_string = ""

        return {
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'source_port': source_port,
            'vhost': vhost,
            'log_timestamp': log_timestamp,
            'tz_offset': tz_offset,
            'http_method': http_method,
            'url_path': url_path,
            'query_string': query_string,
            'http_version': http_version,
            'status_code': int(status_code),
            'bytes_transferred': float(bytes_transferred),
            'response_time_ms': float(response_time_ms),
            'referer': referer,
            'user_agent': user_agent,
            'syslog_priority': syslog_priority,
            'syslog_timestamp': syslog_timestamp,
            'server_name': server_name,
            'process': process,
            'pid': pid
        }
    except Exception:
        # Avoid crashing the pipeline on any parsing errors
        return None
