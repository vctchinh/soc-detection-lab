import argparse, json
from datetime import datetime, timezone
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('source')
p.add_argument('output')
p.add_argument('--start', required=True)
p.add_argument('--end', required=True)
a = p.parse_args()

def as_utc(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('timestamp needs an explicit UTC offset')
    return dt.astimezone(timezone.utc)

start, end = as_utc(a.start), as_utc(a.end)
if end <= start:
    raise SystemExit('end must be later than start')
source, output = Path(a.source), Path(a.output)
if not source.is_file() or output.exists():
    raise SystemExit('source missing or output already exists')
output.parent.mkdir(parents=True, exist_ok=True)
kept = rejected = 0
with source.open(encoding='utf-8') as inp, output.open('x', encoding='utf-8') as out:
    for line_no, line in enumerate(inp, 1):
        raw = line.strip()
        if not raw or set(raw) == {'\x00'}:
            continue
        try:
            event = json.loads(raw)
            ts = as_utc(event['timestamp'])
        except (ValueError, KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
            rejected += 1
            if not all(c == '\x00' for c in raw):
                print(f'warn line {line_no}: {type(exc).__name__}')
            continue
        if start <= ts < end:
            out.write(json.dumps(event, ensure_ascii=False) + '\n')
            kept += 1
print(f'kept={kept} rejected={rejected}; output={output}')
