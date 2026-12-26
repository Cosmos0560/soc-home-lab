"""Write the Elasticsearch search bodies of one run (PLAN.md P3-6).

Runbook: docs/lab/11-run-and-export.md, section 4.
Runs on: Elastic VM, in ~/elastic, with the system's python3 (standard library only).

    python3 build_query.py 2026-11-11T12:00:00Z 2026-11-11T12:02:00Z t1136_001_*.lucene

writes `query.json` (the events of the window that match one of the rules; every event of the window
when no file is given) and `query-alerts.json` (the alerts), and prints both for a check. It sends
nothing and asks for nothing: curl does the search."""

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

HOST = "win10-victim"
SIZE = 100  # the sanitizer refuses more events per file
TIME = "%Y-%m-%dT%H:%M:%SZ"
# An alert is written when the rule runs, minutes after the event (runbook 12, section 4).
ALERT_DELAY = timedelta(minutes=20)


def window(start: str, end: str) -> dict[str, object]:
    return {"range": {"@timestamp": {"gte": start, "lt": end}}}


def body(filters: list[dict[str, object]]) -> dict[str, object]:
    return {
        "size": SIZE,
        "sort": [{"@timestamp": "asc"}],
        "query": {"bool": {"filter": filters}},
    }


def queries(start: str, end: str, rules: list[str]) -> dict[str, dict[str, object]]:
    """File name -> search body."""
    first, last = datetime.strptime(start, TIME), datetime.strptime(end, TIME)
    if first >= last:
        raise ValueError("the start must be before the end")
    events = [window(start, end), {"term": {"host.name": HOST}}]
    if rules:
        text = " OR ".join(f"({rule})" for rule in rules)
        events.append({"query_string": {"query": text}})
    alerts_end = (last + ALERT_DELAY).strftime(TIME)
    return {
        "query.json": body(events),
        "query-alerts.json": body([window(start, alerts_end)]),
    }


def main(arguments: list[str]) -> int:
    if len(arguments) < 2:
        print("usage: build_query.py <start> <end> [<rule>.lucene ...]", file=sys.stderr)
        return 2
    try:
        rules = [Path(name).read_text(encoding="utf-8").strip() for name in arguments[2:]]
        if not all(rules):
            raise ValueError("a rule file is empty")
        bodies = queries(arguments[0], arguments[1], rules)
    except (OSError, ValueError) as error:
        print(f"build_query.py: {error}", file=sys.stderr)
        return 1
    for name, content in bodies.items():
        text = json.dumps(content, indent=2) + "\n"
        Path(name).write_text(text, encoding="utf-8")
        print(f"== {name}\n{text}", end="")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
