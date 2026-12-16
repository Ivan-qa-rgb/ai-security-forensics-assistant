import base64
import csv
import io
import json
import re
from datetime import datetime

IOC_PATTERNS = {
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "domain": r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
    "url": r"https?://[^\s\"'<>]+",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
}

FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps", "py", "js", "vbs",
    "lnk", "tmp", "log", "txt", "csv", "json", "xml", "ini", "msi",
}


def _valid_ipv4(value: str) -> bool:
    return all(0 <= int(part) <= 255 for part in value.split("."))


def _valid_domain(value: str) -> bool:
    return value.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS


def parse_events(data: bytes, filename: str) -> list[dict]:
    text = data.decode("utf-8", errors="replace")
    if filename.lower().endswith((".jsonl", ".json")):
        events = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
        return events
    reader = csv.DictReader(io.StringIO(text))
    return [dict(row) for row in reader]


def _timestamp(event: dict) -> str:
    for key in ("timestamp", "time", "datetime", "date", "@timestamp"):
        value = event.get(key)
        if value:
            return str(value)
    return ""


def build_timeline(events: list[dict]) -> list[dict]:
    def sort_key(event):
        raw = _timestamp(event)
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(raw[:19], fmt)
            except ValueError:
                continue
        return datetime.min

    return sorted(events, key=sort_key)


def extract_iocs(events: list[dict]) -> dict[str, list[str]]:
    found = {name: set() for name in IOC_PATTERNS}
    for event in events:
        for value in event.values():
            text = str(value)
            for name, pattern in IOC_PATTERNS.items():
                for match in re.findall(pattern, text):
                    if name == "ipv4" and not _valid_ipv4(match):
                        continue
                    if name == "domain" and not _valid_domain(match):
                        continue
                    found[name].add(match)
    return {name: sorted(values) for name, values in found.items() if values}


def timeline_to_markdown(events: list[dict], limit: int = 50) -> str:
    if not events:
        return "События не найдены."
    keys = list(events[0].keys())
    lines = ["| " + " | ".join(keys) + " |", "|" + "---|" * len(keys)]
    for event in events[:limit]:
        lines.append("| " + " | ".join(str(event.get(k, "")) for k in keys) + " |")
    return "\n".join(lines)


def events_to_text(events: list[dict], limit: int = 80) -> str:
    lines = []
    for event in events[:limit]:
        pairs = [f"{k}={v}" for k, v in event.items() if v not in (None, "")]
        lines.append("; ".join(pairs))
    return "\n".join(lines)


def decode_powershell_enc(events: list[dict]) -> list[str]:
    results = []
    pattern = r"-enc(?:odedcommand)?\s+([A-Za-z0-9+/=]+)"
    for event in events:
        match = re.search(pattern, str(event.get("command_line", "")), re.IGNORECASE)
        if not match:
            continue
        try:
            decoded = base64.b64decode(match.group(1)).decode("utf-16le")
        except Exception:
            continue
        results.append(f"{_timestamp(event)} {event.get('host', '')}: {decoded}")
    return results
