import base64, json, re
from pathlib import Path
import yaml

def field_matches(event, key, expected):
    field, _, op = key.partition("|")
    value = str(event.get(field) or "")
    options = expected if isinstance(expected, list) else [expected]
    for option in map(str, options):
        if op == "re":
            hit = re.search(option, value)
        else:
            v, o = value.lower(), option.lower()
            if op == "":
                hit = v == o
            elif op == "contains":
                hit = o in v
            elif op == "startswith":
                hit = v.startswith(o)
            elif op == "endswith":
                hit = v.endswith(o)
            else:
                raise ValueError(f"Unsupported modifier: {op}")
        if hit:
            return True
    return False

def rule_matches(event, rule):
    detection = rule["detection"]
    names = detection["condition"].split(" and ")
    return all(
        all(field_matches(event, k, v) for k, v in detection[name.strip()].items())
        for name in names
    )

def decode(command_line):
    m = re.search(r"\s[-/]e(?:c|n[a-z]*)?\s+([A-Za-z0-9+/=]{16,})", command_line, re.I)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1)).decode("utf-16-le", "replace")
    except ValueError:
        return "<could not decode>"

events = json.loads(Path("events.json").read_text(encoding="utf-8-sig"))
if isinstance(events, dict):
    events = [events]
rules = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in Path("rules").glob("*.yml")]
print(f"Loaded {len(rules)} rule(s), checking {len(events)} events\n")



for event in events:
    for rule in rules:
        if rule_matches(event, rule):
            print(f"[{rule['level'].upper()}] {rule['title']}")
            print(f"  Time:    {event.get('UtcTime')} UTC")
            print(f"  Parent:  {event.get('ParentImage')}")
            decoded = decode(event.get("CommandLine") or "")
            if decoded:
                print(f"  Decoded: {decoded}")
            print()