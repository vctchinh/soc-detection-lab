import asyncio
import json
import re
import time

from ..security import decode
from .common import ServiceError, client, request


AGENT_FIELDS = ("id", "name", "ip", "status", "version", "lastKeepAlive")
SCA_FIELDS = ("policy_id", "name", "description", "pass", "fail", "invalid", "total_checks",
              "score", "start_scan", "end_scan")


def select(row, fields):
    return {field: row[field] for field in fields if field in row and
            isinstance(row[field], (str, int, float, bool, type(None)))}


class Manager:
    def __init__(self, settings, transport=None):
        self.http = client(settings.manager_url, settings.manager_ca, insecure=settings.manager_insecure,
                           transport=transport)
        self.extensions = {"sni_hostname": settings.manager_tls_name}
        self.auth = (settings.api_user, settings.api_password)
        self.token = ""
        self.expiry = 0
        self.lock = asyncio.Lock()

    async def credentials(self):
        async with self.lock:
            if self.expiry - 15 > time.time():
                return self.token
            result = await request(self.http, "Manager API", "POST", "/security/user/authenticate",
                                   auth=self.auth, extensions=self.extensions)
            try:
                token = result["data"]["token"]
                if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
                    raise ValueError
                expiry = int(json.loads(decode(token.split(".")[1]))["exp"])
            except (KeyError, IndexError, ValueError, TypeError):
                raise ServiceError("Manager API") from None
            self.expiry, self.token = expiry, token
            return token

    async def get(self, path, params):
        if path != "/agents" and not re.fullmatch(r"/sca/[0-9]{3,8}", path):
            raise ValueError("Đường dẫn Manager API nằm ngoài danh sách cho phép.")
        for attempt in range(2):
            token = await self.credentials()
            try:
                result = await request(self.http, "Manager API", "GET", path, params=params,
                                       headers={"Authorization": f"Bearer {token}"}, extensions=self.extensions)
                data = result["data"]
                if not isinstance(data["affected_items"], list):
                    raise ServiceError("Manager API")
                return data
            except (KeyError, TypeError):
                raise ServiceError("Manager API") from None
            except ServiceError as error:
                if error.code != 401 or attempt:
                    raise
                if self.token == token:
                    self.expiry = 0

    async def agents(self, offset=0, limit=50, *, status=None, agent_id=None):
        params = {"offset": offset, "limit": limit, "select": ",".join(AGENT_FIELDS), "sort": "+id"}
        if status:
            params["status"] = status
        if agent_id:
            if not re.fullmatch(r"[0-9]{3,8}", agent_id):
                raise ValueError("ID agent không hợp lệ.")
            params["agents_list"] = agent_id
        data = await self.get("/agents", params)
        return {"items": [select(row, AGENT_FIELDS) for row in data["affected_items"]],
                "total": data.get("total_affected_items", 0)}

    async def sca(self, agent_id):
        if not re.fullmatch(r"[0-9]{3,8}", agent_id):
            raise ValueError("ID agent không hợp lệ.")
        data = await self.get(f"/sca/{agent_id}", {"limit": 100})
        return [select(row, SCA_FIELDS) for row in data["affected_items"]]
