"""Bulk delivery with per-item outcomes and local idempotent JSONL materialization."""
import base64
import json
import os
from pathlib import Path
import ssl
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from .storage import fsync_directory


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class IndexerWriter:
    def __init__(self, base_url, auth_from_env=True, verify_tls=True, ca_path=None, timeout=5,
                 username_env="WAZUH_INDEXER_USERNAME"):
        parsed = urlsplit(base_url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("invalid Indexer URL")
        self.url = base_url.rstrip("/") + "/_bulk"
        self.timeout = timeout
        context = ssl.create_default_context(cafile=ca_path) if verify_tls else ssl._create_unverified_context()
        self.opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=context))
        self.headers = {"Content-Type": "application/x-ndjson"}
        if auth_from_env:
            token = os.environ.get("WAZUH_INDEXER_TOKEN")
            username = os.environ.get(username_env)
            password = os.environ.get("WAZUH_INDEXER_PASSWORD")
            if (token or username or password) and parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "::1"):
                raise ValueError("Indexer credentials require TLS")
            if token:
                self.headers["Authorization"] = f"Bearer {token}"
            elif username and password:
                encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
                self.headers["Authorization"] = f"Basic {encoded}"

    def send(self, rows):
        lines = []
        for row in rows:
            op = row["operation"]
            lines.append(json.dumps({op: {"_index": row["index_name"], "_id": row["target_id"]}}))
            body = row["body"]
            if op == "update":
                body = json.dumps({"doc": json.loads(body), "doc_as_upsert": True})
            lines.append(body)
        req = Request(self.url, data=("\n".join(lines) + "\n").encode(), headers=self.headers, method="POST")
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                items = json.loads(response.read(16 * 1024 * 1024))["items"]
            if len(items) != len(rows):
                raise ValueError("bulk item count mismatch")
            statuses = [int(item[row["operation"]]["status"]) for row, item in zip(rows, items)]
            if any(not 200 <= status <= 599 for status in statuses):
                raise ValueError("invalid bulk status")
            return statuses
        except HTTPError as error:
            code = error.code
            error.close()
            return [code if code >= 400 else 503] * len(rows)
        except (URLError, OSError, ValueError, KeyError, TypeError):
            return [503] * len(rows)


class FileSink:
    """Ack into the local ledger, then atomically publish one row per external ID."""
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def send(self, rows):
        return [200] * len(rows)

    def publish(self, outbox):
        indexes = outbox.db.execute("SELECT DISTINCT index_name FROM outbox WHERE state='sent'").fetchall()
        for index, in indexes:
            rows = outbox.db.execute("""
                SELECT target_id,body FROM (
                    SELECT target_id,body,row_number() OVER (PARTITION BY target_id ORDER BY batch DESC,rowid DESC) rn
                    FROM outbox WHERE index_name=? AND state='sent'
                ) WHERE rn=1 ORDER BY target_id
            """, (index,))
            path = self.directory / (index + ".jsonl")
            with NamedTemporaryFile(dir=self.directory, delete=False) as handle:
                temporary = Path(handle.name)
                try:
                    for key, body in rows:
                        handle.write((json.dumps({"_id": key})[:-1] + ',"_source":' + body + "}\n").encode())
                    handle.flush()
                    os.fsync(handle.fileno())
                    handle.close()
                    os.replace(temporary, path)
                finally:
                    temporary.unlink(missing_ok=True)
        fsync_directory(self.directory)
