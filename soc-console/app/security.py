import base64
from collections import deque
import hmac
import json
import secrets
import time

from fastapi import HTTPException, Request, Response


COOKIE = "soc_session"
SESSION_TTL = 8 * 60 * 60
LOGIN_TTL = 10 * 60


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


class Signed:
    def __init__(self, secret: str):
        self.key = secret.encode()

    def create(self, scope: str, data: dict, lifetime: int) -> str:
        payload = encode(json.dumps([scope, int(time.time()) + lifetime, data], separators=(",", ":")).encode())
        signature = encode(hmac.digest(self.key, payload.encode(), "sha256"))
        return f"{payload}.{signature}"

    def read(self, scope: str, token: str) -> dict | None:
        if len(token) > 4000:
            return None
        try:
            payload, signature = token.split(".")
            expected = hmac.digest(self.key, payload.encode(), "sha256")
            if not hmac.compare_digest(decode(signature), expected):
                return None
            kind, expiry, data = json.loads(decode(payload))
            if kind == scope and expiry > time.time() and isinstance(data, dict):
                return data
        except (ValueError, TypeError, UnicodeError):
            pass
        return None


class LoginLimit:
    def __init__(self):
        self.attempts = deque()

    def take(self):
        now = time.monotonic()
        while self.attempts and self.attempts[0] <= now - 60:
            self.attempts.popleft()
        if len(self.attempts) >= 5:
            raise HTTPException(429, "Đã thử đăng nhập quá nhiều lần. Vui lòng chờ một phút.",
                                headers={"Retry-After": "60"})
        self.attempts.append(now)


def session(request: Request) -> dict | None:
    return request.app.state.signed.read("session", request.cookies.get(COOKIE, ""))


def require_session(request: Request) -> dict:
    value = session(request)
    if value is None or not value.get("user"):
        raise HTTPException(401, "Vui lòng đăng nhập.")
    return value


def set_session(request: Request, response: Response, user: str | None = None):
    lifetime = SESSION_TTL if user else LOGIN_TTL
    data = {"csrf": secrets.token_urlsafe(32), "user": user}
    token = request.app.state.signed.create("session", data, lifetime)
    response.set_cookie(COOKIE, token, max_age=lifetime, secure=True, httponly=True, samesite="strict")
    return data


def require_post_csrf(request: Request):
    value = session(request)
    token = request.headers.get("x-csrf-token", "")
    origin = request.headers.get("origin")
    if (value is None or not token.isascii() or not hmac.compare_digest(value["csrf"], token)
            or (origin is not None and origin != f"https://{request.headers.get('host', '')}")):
        raise HTTPException(403, "Mã CSRF không hợp lệ. Hãy tải lại trang.")
