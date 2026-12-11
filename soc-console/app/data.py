import csv
from datetime import datetime
import hashlib
import io
import json
import math
import re
import time
import xml.etree.ElementTree as ET

from fastapi import HTTPException, Response


def project(row, fields):
    selected = {}
    for field in fields:
        keys = field.split(".")
        source = row
        for key in keys:
            if not isinstance(source, dict) or key not in source:
                break
            source = source[key]
        else:
            if isinstance(source, dict) or (isinstance(source, list) and
                                           any(isinstance(value, (dict, list)) for value in source)):
                continue
            target = selected
            for key in keys[:-1]:
                target = target.setdefault(key, {})
            target[keys[-1]] = source
    return selected


def hits(result):
    return result["hits"]["hits"]


def total(result):
    value = result["hits"]["total"]
    return value["value"] if isinstance(value, dict) else value


def buckets(result, name):
    return result.get("aggregations", {}).get(name, {}).get("buckets", [])


class Cursor:
    def __init__(self, signed, name, params, reference=None):
        self.signed = signed
        self.name = f"cursor/{name}"
        filters = params.model_dump(mode="json", exclude={"cursor"})
        self.fingerprint = hashlib.sha256(json.dumps([reference, filters], sort_keys=True).encode()).hexdigest()
        self.after = None
        self.used = 0
        self.bounds = params.bounds() if hasattr(params, "bounds") else None
        if params.cursor:
            parsed = signed.read(self.name, params.cursor)
            if parsed is None or parsed["filters"] != self.fingerprint:
                raise HTTPException(400, "Mốc phân trang hết hạn hoặc bộ lọc đã đổi. Hãy trở về trang đầu.")
            self.after, self.used = parsed["after"], parsed["used"]
            if parsed["bounds"]:
                self.bounds = tuple(datetime.fromisoformat(value) for value in parsed["bounds"])

    def next(self, rows):
        return self.token(rows[-1]["sort"], self.used + len(rows))

    def token(self, after, used):
        return self.signed.create(self.name, {
            "filters": self.fingerprint, "after": after, "used": used,
            "bounds": self.window(),
        }, 1800)

    def window(self):
        return [value.isoformat() for value in self.bounds] if self.bounds else None


def csv_response(name, columns, rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(columns)
    for row in rows:
        writer.writerow(safe_cell(cell) for cell in row)
    return Response(output.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


def safe_cell(cell):
    if isinstance(cell, list):
        cell = ", ".join(map(str, cell))
    if isinstance(cell, str) and (cell.startswith(("\t", "\r", "\n")) or
                                  cell.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + cell
    return cell


def clean(value, pattern):
    if isinstance(value, dict):
        return {key: clean(item, pattern) for key, item in value.items()}
    if isinstance(value, list):
        return [clean(item, pattern) for item in value]
    if isinstance(value, str):
        return pattern.sub("[đã ẩn]", value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def redaction_pattern(settings):
    secrets = sorted({settings.api_password, settings.index_password, settings.password_hash, settings.secret,
                      settings.webhook_url, settings.webhook_chat_id}
                     - {""}, key=len, reverse=True)
    return re.compile("|".join(map(re.escape, secrets))) if secrets else re.compile(r"(?!)")


def ai_health(path, settings=None):
    try:
        with path.open(encoding="utf-8") as stream:
            value = json.loads(stream.read(256_000))
            age = max(0, round(time.time() - path.stat().st_mtime))
        outbox = value["outbox"]
        if not isinstance(outbox, dict):
            raise ValueError
        lag = value.get("event_lag_s")
        pending = outbox.get("pending", 0)
        dead = outbox.get("dead_letter", 0)
        errors = value.get("bulk_documents_with_errors", 0)
        if any(not isinstance(n, int) or n < 0 for n in (pending, dead, errors)) or (
            lag is not None and (not isinstance(lag, (int, float)) or not math.isfinite(lag))
        ):
            raise ValueError
        latency = value.get("latency_ms", {}).get("read_to_sent", {})
        p95 = latency.get("p95") if latency.get("n", 0) else None
        rate = value.get("alerts_per_s")
        lag_warn, lag_critical = (settings.lag_warn, settings.lag_critical) if settings else (60, 300)
        backlog_warn, backlog_critical = (settings.backlog_warn, settings.backlog_critical) if settings else (1000, 10000)
        status = "ok"
        if (lag or 0) > lag_warn or pending > backlog_warn or errors:
            status = "warning"
        if (lag or 0) > lag_critical or pending > backlog_critical or dead:
            status = "critical"
        if age > (settings.health_stale if settings else 120):
            status = "stale"
        return {"status": status, "age_s": age, "event_lag_s": lag, "p95_ms": p95, "alerts_per_s": rate,
                "pending": pending, "bulk_errors": errors, "dead_letter": dead}
    except (OSError, ValueError, KeyError, TypeError):
        return {"status": "unavailable"}


def local_rules(path):
    content = path.read_text(encoding="utf-8-sig")
    content = re.sub(r"^\s*<\?xml[^?]+\?>", "", content)
    if re.search(r"<!\s*(DOCTYPE|ENTITY)\b", content, re.IGNORECASE):
        raise ValueError("Khai báo XML không được hỗ trợ.")
    root = ET.fromstring("<ruleset>" + content + "</ruleset>")
    return [dict(id=rule.attrib["id"], level=int(rule.attrib["level"]),
                 description=rule.findtext("description", ""), mitre=[x.text for x in rule.findall("./mitre/id")])
            for rule in root.iter("rule")]
