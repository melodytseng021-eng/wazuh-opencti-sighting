import argparse
import ipaddress
import json
import re
from pathlib import Path
from datetime import datetime, timezone


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def parse_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def load_indicators(path):
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    indicators = []

    for obj in bundle["objects"]:
        if obj["type"] != "indicator":
            continue

        pattern = re.fullmatch(
            r"\[ipv4-addr:value = '([^']+)'\]",
            obj["pattern"]
        )
        if not pattern:
            raise ValueError("Unsupported STIX pattern")

        ip = parse_ip(pattern.group(1))
        start = parse_time(obj.get("valid_from"))
        end = parse_time(obj.get("valid_until"))

        if not ip or not start:
            raise ValueError("Invalid indicator")

        if "valid_until" in obj and (not end or end <= start):
            raise ValueError("Invalid validity period")

        indicators.append({
            "id": obj["id"],
            "ip": ip,
            "start": start,
            "end": end
        })

    return indicators


def analyze_alert(alert, indicators):
    event_id = alert["id"]
    host = alert.get("agent", {}).get("name")
    raw_time = alert.get("timestamp")
    event_time = parse_time(raw_time)
    source_ip = parse_ip(alert.get("data", {}).get("srcip"))

    candidates = [
        i for i in indicators if i["ip"] == source_ip
    ]

    # Baseline: IP-only comparison
    if not source_ip:
        baseline = "INSUFFICIENT"
    elif candidates:
        baseline = "MATCH"
    else:
        baseline = "EXCLUDE"

    # Improved: IP and validity period
    active = []

    if not source_ip or not event_time or not host:
        improved = "INSUFFICIENT"
        reason = "Missing or invalid IP, time or host"

    elif not candidates:
        improved = "EXCLUDE"
        reason = "IP not found in indicators"

    else:
        active = [
            i for i in candidates
            if event_time >= i["start"]
            and (i["end"] is None or event_time < i["end"])
        ]

        if active:
            improved = "MATCH"
            reason = "IP matched within validity period"
        else:
            improved = "EXCLUDE"
            reason = "Indicator outside validity period"

    result = {
        "event_id": event_id,
        "host": host,
        "timestamp": raw_time,
        "source_ip": source_ip,
        "baseline": baseline,
        "improved": improved,
        "reason": reason
    }

    sightings = []

    for indicator in active:
        seen_at = event_time.isoformat()

        sightings.append({
            "type": "sighting",
            "sighting_id": f"SIGHTING-{event_id}-{indicator['id']}",
            "sighting_of_ref": indicator["id"],
            "event_id": event_id,
            "host": host,
            "source_ip": source_ip,
            "first_seen": seen_at,
            "last_seen": seen_at,
            "count": 1
        })

    return result, sightings


def summarize(results, method):
    return {
        "total": len(results),
        "matches": sum(r[method] == "MATCH" for r in results),
        "correct": sum(r[method] == r["expected"] for r in results),
        "false_positives": sum(
            r["expected"] == "EXCLUDE" and r[method] == "MATCH"
            for r in results
        ),
        "unsupported_matches": sum(
            r["expected"] == "INSUFFICIENT" and r[method] == "MATCH"
            for r in results
        ),
        "missed_matches": sum(
            r["expected"] == "MATCH" and r[method] != "MATCH"
            for r in results
        )
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--alerts", default="data/wazuh_alerts.jsonl")
    parser.add_argument("--indicators", default="data/indicators.json")
    parser.add_argument("--expected", default="data/expected_results.json")
    parser.add_argument("--output-dir", default="docs/evidence")
    args = parser.parse_args()

    indicators = load_indicators(args.indicators)

    alerts = [
        json.loads(line)
        for line in Path(args.alerts).read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]

    expected = json.loads(
        Path(args.expected).read_text(encoding="utf-8")
    )

    ids = [alert["id"] for alert in alerts]
    if len(set(ids)) != len(ids) or set(ids) != set(expected):
        raise ValueError("Alert IDs and expected case IDs do not match")

    results = []
    sightings = []

    print("Wazuh - OpenCTI Indicator Matching")
    print("=" * 75)

    for alert in alerts:
        result, new_sightings = analyze_alert(alert, indicators)
        result["expected"] = expected[result["event_id"]]
        result["passed"] = result["improved"] == result["expected"]

        results.append(result)
        sightings.extend(new_sightings)

        print(
            f"{result['event_id']:10} "
            f"Baseline: {result['baseline']:13} "
            f"Improved: {result['improved']:13} "
            f"{'PASS' if result['passed'] else 'FAIL'}"
        )

    summary = {
        "baseline": summarize(results, "baseline"),
        "improved": summarize(results, "improved"),
        "sighting_count": len(sightings)
    }

    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)

    for filename, content in [
        ("test-results.json", results),
        ("sightings.json", sightings),
        ("summary.json", summary)
    ]:
        (output / filename).write_text(
            json.dumps(content, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )

    print("=" * 75)
    print(json.dumps(summary, indent=2))
    print(f"Results saved to: {output}")


if __name__ == "__main__":
    main()
