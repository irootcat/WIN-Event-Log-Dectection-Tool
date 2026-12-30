import json
from datetime import datetime, timedelta
from pathlib import Path

events = json.loads(Path("security.json").read_text(encoding="utf-8-sig"))
if isinstance(events, dict):
    events = [events]
for e in events:
    e["when"] = datetime.fromisoformat(e["Time"])
events.sort(key=lambda e: e["when"])

def same_user(a, b):
    return (a.get("TargetUserName") or "").lower() == (b.get("TargetUserName") or "").lower()

seen = set()
for ok in events:
    if ok["EventID"] != 4624 or ok.get("LogonType") not in ("2", "3", "10"):
        continue
    fails = [e for e in events if e["EventID"] == 4625 and same_user(e, ok)
             and timedelta(0) <= ok["when"] - e["when"] <= timedelta(minutes=10)]
    if len(fails) < 5:
        continue
    later = [e for e in events
             if timedelta(0) <= e["when"] - ok["when"] <= timedelta(minutes=30)]
    created = {e["TargetSid"]: e["TargetUserName"] for e in later if e["EventID"] == 4720}
    for add in later:
        sid = add.get("MemberSid")
        if add["EventID"] == 4732 and add.get("TargetSid") == "S-1-5-32-544" and sid in created:
            if sid not in seen:
                seen.add(sid)
                print("[HIGH] Possible account compromise")
                print(f"  {len(fails)} failed logins, then success for: {ok['TargetUserName']}")
                print(f"  Then new admin created: {created[sid]} (by {add.get('SubjectUserName')})")

if not seen:
    print("No attack chain found")
