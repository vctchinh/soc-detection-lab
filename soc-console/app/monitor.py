import asyncio
from datetime import datetime, timedelta, timezone
import logging
from time import time
from urllib.parse import quote, urlsplit

import httpx
from starlette.concurrency import run_in_threadpool

from . import queries
from .clients.indexer import INCIDENTS
from .data import ai_health, clean, hits, project


log = logging.getLogger("soc_console")


async def sample_health(settings, store):
    epoch = int(time())
    snapshot = await run_in_threadpool(ai_health, settings.health, settings)
    if snapshot["status"] in {"stale", "unavailable"}:
        snapshot = {}
    await run_in_threadpool(store.record_health, epoch, snapshot)


async def health_loop(settings, store):
    while True:
        try:
            await sample_health(settings, store)
        except Exception as error:
            log.warning("Không lưu được mẫu health (%s)", type(error).__name__)
        await asyncio.sleep(30)


def webhook_payload(settings, incident):
    host = urlsplit(settings.webhook_url).hostname or ""
    campaign = str(incident["campaign_id"])
    band = incident.get("ai", {}).get("priority_band", "")
    level = incident.get("severity_max", "")
    src = str(incident.get("src") or "—")[:128]
    hosts = ", ".join(str(value)[:128] for value in incident.get("hosts", [])[:10])[:500]
    text = (f"SOC Console | {band} | Level {level}\n"
            f"Nguồn: {src} | Host: {hosts or '—'} | Số alert: {incident.get('members', 0)}\n"
            f"https://localhost:18080/#incidents/{quote(campaign, safe='')}")
    if host == "api.telegram.org":
        return {"chat_id": settings.webhook_chat_id, "text": text, "link_preview_options": {"is_disabled": True}}
    if host in {"discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com"}:
        return {"content": text, "allowed_mentions": {"parse": []}}
    if host == "hooks.slack.com":
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {"text": text}


class Webhook:
    def __init__(self, settings, store, indexer, redact, transport=None):
        self.settings, self.store, self.indexer, self.redact = settings, store, indexer, redact
        self.transport = transport
        self.since = datetime.now(timezone.utc)
        self.end = None
        self.after = None

    async def dispatch(self, http, incident):
        campaign = incident["campaign_id"]
        if not self.settings.webhook_url or await run_in_threadpool(self.store.notified, campaign):
            return
        payload = webhook_payload(self.settings, clean(incident, self.redact))
        delivered = False
        for attempt in range(4):
            try:
                async with asyncio.timeout(5):
                    response = await http.post(self.settings.webhook_url, json=payload)
                if response.is_success:
                    delivered = True
                    break
            except (TimeoutError, httpx.HTTPError):
                pass
            if attempt < 3:
                await asyncio.sleep(min(2 ** attempt, 4))
        await run_in_threadpool(self.store.record_notification, campaign, delivered, int(time()))
        if not delivered:
            log.warning("Webhook hết lượt thử gửi cảnh báo.")

    async def poll(self, http):
        if not self.settings.webhook_url:
            return
        self.end = self.end or datetime.now(timezone.utc)
        rows = hits(await self.indexer.search(
            INCIDENTS, queries.incident_changes((self.since, self.end), 31, self.after, high_only=True)))
        for hit in rows[:30]:
            await self.dispatch(http, project(hit["_source"], queries.CHANGE_FIELDS))
        if len(rows) > 30:
            self.after = rows[29]["sort"]
        else:
            self.since, self.end, self.after = self.end - timedelta(seconds=2), None, None

    async def run(self):
        if not self.settings.webhook_url:
            return
        async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False,
                                     transport=self.transport) as http:
            while True:
                await asyncio.sleep(30)
                try:
                    await self.poll(http)
                except Exception as error:
                    log.warning("Không kiểm tra được hàng đợi webhook (%s)", type(error).__name__)
