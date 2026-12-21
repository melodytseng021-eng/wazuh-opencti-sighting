import json
from datetime import datetime
from pathlib import Path

before = input("Enter your event time BEFORE expiration (UTC): ")
after = input("Enter your event time AFTER expiration (UTC): ")

parse = lambda t: datetime.fromisoformat(t.replace("Z", "+00:00"))

start = parse("2026-12-01T00:00:00Z")
end = parse("2026-12-11T00:00:00Z")

if not start <= parse(before) < end or not parse(after) >= end:
    raise ValueError("Please check the selected event times")

base = json.loads(
    Path("data/wazuh_alerts.jsonl").read_text().splitlines()[0]
)

cases = [
    dict(base, id="PERSONAL-001", timestamp=before),
    dict(base, id="PERSONAL-002", timestamp=after)
]

Path("data/personal_alerts.jsonl").write_text(
    "\n".join(json.dumps(c) for c in cases) + "\n"
)

Path("data/personal_expected.json").write_text(
    json.dumps({
        "PERSONAL-001": "MATCH",
        "PERSONAL-002": "EXCLUDE"
    }, indent=2)
)

print("Personal test cases created successfully.")
