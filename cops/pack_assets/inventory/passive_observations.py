"""Review saved passive DNS/certificate observation counts without collection."""

from pathlib import Path

from safe_reader import run


def summarize(value):
    records = value.get("records")
    if not isinstance(records, list) or len(records) > 2_000:
        raise ValueError
    counts = {"certificate": 0, "dns": 0}
    with_owner = 0
    for record in records:
        if not isinstance(record, dict) or set(record) != {"environment", "hostname", "owner", "record_type"}:
            raise ValueError
        if not all(isinstance(record[key], str) and record[key] for key in record):
            raise ValueError
        if record["record_type"] not in counts:
            raise ValueError
        counts[record["record_type"]] += 1
        with_owner += 1
    return {"observation_count": len(records), "record_type_counts": counts, "provenance_present_count": with_owner}


if __name__ == "__main__":
    raise SystemExit(run("network-passive-discovery", summarize, Path(__file__).with_name("fixture.json")))
