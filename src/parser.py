import re
from datetime import datetime


def parse_log_line(line):
    """
    Parse a Linux SSH authentication log entry.
    """

    # Identify the timestamp and hostname.
    header_pattern = r"^(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)"

    header_match = re.search(header_pattern, line)

    if not header_match:
        return None

    timestamp_text = header_match.group(1)
    hostname = header_match.group(2)

    # Identify the login event.
    failed_pattern = r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})"

    accepted_pattern = r"Accepted password for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})"

    failed_match = re.search(failed_pattern, line)
    accepted_match = re.search(accepted_pattern, line)

    if failed_match:
        event_type = "failed_login"
        username = failed_match.group(1)
        source_ip = failed_match.group(2)

    elif accepted_match:
        event_type = "successful_login"
        username = accepted_match.group(1)
        source_ip = accepted_match.group(2)

    else:
        return None

    return {
        "timestamp": timestamp_text,
        "hostname": hostname,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "raw_line": line.strip()
    }
