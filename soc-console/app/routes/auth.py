import hmac

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from ..models import Login
from ..passwords import verify_password
from ..security import COOKIE, set_session, session


router = APIRouter()


@router.get("/")
def home(request: Request):
    return FileResponse(request.app.state.web / "index.html")


@router.get("/api/session")
def get_session(request: Request, response: Response):
    value = session(request)
    return value or set_session(request, response)


@router.post("/api/login")
async def login(request: Request, response: Response, credentials: Login):
    request.app.state.login_limit.take()
    settings = request.app.state.settings
    valid_password = await run_in_threadpool(verify_password, credentials.password, settings.password_hash)
    valid_user = hmac.compare_digest(credentials.user.encode(), settings.user.encode())
    if not (valid_password and valid_user):
        raise HTTPException(401, "Tên đăng nhập hoặc mật khẩu không đúng.")
    return set_session(request, response, settings.user)


@router.post("/api/logout", status_code=204)
def logout():
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return response
