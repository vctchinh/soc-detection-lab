import asyncio
import ssl

import httpx


class ServiceError(Exception):
    def __init__(self, service, code=502):
        self.service, self.code = service, code
        super().__init__(self.message)

    @property
    def message(self):
        if self.code in (401, 403):
            return f"{self.service} từ chối xác thực hoặc quyền đọc của SOC Console."
        if self.code in (408, 504):
            return f"{self.service} vượt quá thời gian truy vấn."
        if self.code == 429:
            return f"{self.service} đang giới hạn truy vấn. Vui lòng thử lại."
        return f"Không đọc được dữ liệu từ {self.service}."


def client(url, ca, *, insecure=False, transport=None, auth=None):
    verify = False if insecure else (True if transport else ssl.create_default_context(cafile=ca))
    return httpx.AsyncClient(base_url=url, verify=verify, transport=transport, auth=auth,
                             timeout=httpx.Timeout(8, connect=3), trust_env=False, follow_redirects=False)


async def request(http, service, method, path, **kwargs):
    try:
        async with asyncio.timeout(10):
            for attempt in range(2):
                response = await http.request(method, path, **kwargs)
                code = response.status_code
                if attempt == 0 and (code >= 500 or code == 429):
                    await asyncio.sleep(0.2)
                    continue
                if not response.is_success:
                    raise ServiceError(service, code)
                result = response.json()
                if not isinstance(result, dict):
                    raise ServiceError(service)
                return result
    except (TimeoutError, httpx.TimeoutException):
        raise ServiceError(service, 504) from None
    except (httpx.HTTPError, ValueError):
        raise ServiceError(service) from None
