import asyncio
from contextlib import asynccontextmanager
import logging
from pathlib import Path
import sqlite3

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .cache import QueryCache
from .clients.common import ServiceError
from .clients.indexer import Indexer
from .clients.manager import Manager
from .config import Settings
from .data import clean, redaction_pattern
from .monitor import Webhook, health_loop
from .routes import auth, events, holdout, investigation, lab, triage_metrics
from .passwords import hash_parts
from .security import LoginLimit, Signed, require_post_csrf
from .triage import TriageStore


WEB = Path(__file__).with_name("static")
log = logging.getLogger("soc_console")


def create_app(settings=None, index_transport=None, manager_transport=None):
    settings = settings or Settings.from_env()
    hash_parts(settings.password_hash)
    redact = redaction_pattern(settings)

    class SafeJSON(JSONResponse):
        def render(self, content):
            return super().render(clean(content, redact))

    @asynccontextmanager
    async def lifespan(app):
        app.state.store = TriageStore(settings.db)
        await run_in_threadpool(app.state.store.initialize)
        indexer = Indexer(settings, index_transport)
        async with indexer.http:
            manager = Manager(settings, manager_transport)
            async with manager.http:
                app.state.indexer, app.state.manager = indexer, manager
                app.state.holdout_lock = asyncio.Lock()
                jobs = [asyncio.create_task(health_loop(settings, app.state.store))]
                if settings.webhook_url:
                    webhook = Webhook(settings, app.state.store, indexer, redact)
                    jobs.append(asyncio.create_task(webhook.run()))
                try:
                    yield
                finally:
                    for job in jobs:
                        job.cancel()
                    await asyncio.gather(*jobs, return_exceptions=True)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.settings, app.state.web, app.state.redact = settings, WEB, redact
    app.state.signed = Signed(settings.secret)
    app.state.login_limit = LoginLimit()
    app.state.cache = QueryCache()
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    @app.middleware("http")
    async def protect(request: Request, call_next):
        try:
            if request.method == "POST":
                require_post_csrf(request)
                length = request.headers.get("content-length", "")
                if not length.isascii() or not length.isdecimal() or len(length) > 5 or int(length) > 65_536:
                    raise HTTPException(413, "Nội dung gửi vượt giới hạn 64 KiB.")
            response = await call_next(request)
        except HTTPException as error:
            response = JSONResponse({"detail": error.detail}, status_code=error.status_code)
        except Exception as error:
            log.error("SOC Console request failed (%s)", type(error).__name__)
            response = JSONResponse({"detail": "SOC Console gặp lỗi khi xử lý yêu cầu."}, status_code=500)
        response.headers.update({
            "Cache-Control": "no-store",
            "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                        "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
                                        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        })
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        fields = sorted({str(item["loc"][-1]) for item in error.errors() if item["loc"]
                         and item["type"] != "extra_forbidden" and str(item["loc"][-1]).isascii()
                         and str(item["loc"][-1]).replace("_", "").isalnum()})
        suffix = f" Kiểm tra các trường {', '.join(fields)}." if fields else ""
        return JSONResponse({"detail": "Dữ liệu hoặc khoảng thời gian không hợp lệ." + suffix}, status_code=422)

    @app.exception_handler(ServiceError)
    async def upstream_error(request, error):
        status = 504 if error.code in (408, 504) else 503 if error.code == 429 else 502
        return JSONResponse({"detail": error.message}, status_code=status)

    @app.exception_handler(sqlite3.OperationalError)
    async def database_error(request, error):
        return JSONResponse({"detail": "Không thể truy cập cơ sở dữ liệu triage."}, status_code=503)

    app.include_router(auth.router)
    for api in (investigation.router, triage_metrics.router, events.router, lab.router, holdout.router):
        app.include_router(api, default_response_class=SafeJSON)
    app.mount("/static", StaticFiles(directory=WEB), name="static")
    return app
