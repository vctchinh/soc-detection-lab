"""Install AI-only templates or import saved objects using HTTPS and a trusted CA."""
import base64
import json
import os
from pathlib import Path
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

HERE = Path(__file__).resolve().parent


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(mode, route, payload, content_type, method):
    dashboard = mode == "dashboards"
    url = os.environ["WAZUH_DASHBOARD_URL" if dashboard else "WAZUH_INDEXER_URL"]
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("expected a clean HTTPS endpoint")
    ca = (os.environ.get("WAZUH_DASHBOARD_CA") if dashboard else None) or os.environ["WAZUH_INDEXER_CA"]
    auth = f"{os.environ['WAZUH_INDEXER_USER']}:{os.environ['WAZUH_INDEXER_PASSWORD']}"
    headers = {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode(),
               "Content-Type": content_type}
    if dashboard:
        headers["osd-xsrf"] = "true"
        if os.environ.get("WAZUH_DASHBOARD_TENANT"):
            headers["securitytenant"] = os.environ["WAZUH_DASHBOARD_TENANT"]
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
    try:
        with opener.open(Request(url.rstrip("/") + route, data=payload, headers=headers, method=method),
                         timeout=30) as response:
            result = json.load(response)
    except HTTPError as error:
        code = error.code
        error.close()
        raise ValueError(f"HTTP {code} deploying {mode}") from None
    except URLError:
        raise ValueError(f"HTTPS connection failed deploying {mode}") from None
    return result


def main(mode):
    if mode == "templates":
        templates = HERE.parent / "src/siem_ml_v2/service/templates"
        for index in ("wazuh-ai-alerts", "wazuh-ai-incidents"):
            result = request(mode, "/_index_template/" + index,
                             (templates / f"{index}.json").read_bytes(), "application/json", "PUT")
            if result.get("acknowledged") is not True:
                raise ValueError(f"template {index} was not acknowledged")
            print(f"Installed template {index}")
    elif mode == "dashboards":
        boundary = uuid4().hex
        raw = (HERE / "dashboards/ai_soc.ndjson").read_bytes()
        payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ai_soc.ndjson\"\r\n"
                   "Content-Type: application/x-ndjson\r\n\r\n").encode() + raw + f"\r\n--{boundary}--\r\n".encode()
        import_path = os.environ.get("WAZUH_DASHBOARD_IMPORT_PATH", "/_dashboards/api/saved_objects/_import")
        if import_path not in ("/_dashboards/api/saved_objects/_import", "/api/saved_objects/_import"):
            raise ValueError("unsupported dashboard import path")
        result = request(mode, import_path + "?overwrite=true", payload,
                         f"multipart/form-data; boundary={boundary}", "POST")
        if result.get("success") is not True:
            raise ValueError("dashboard import did not report success")
        print(f"Imported {result.get('successCount', 0)} saved objects")
    else:
        raise ValueError("expected templates or dashboards")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (ValueError, KeyError, OSError) as exc:
        if isinstance(exc, ValueError):
            sys.exit(str(exc))
        sys.exit("Deployment failed. Check the environment, CA and local assets.")
