from dataclasses import dataclass
import os
from pathlib import Path
import re
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[2]


def endpoint(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise ValueError("Endpoint Wazuh phải là địa chỉ HTTPS gốc.")
    return value.rstrip("/")


def webhook_endpoint(value):
    if not value:
        return ""
    try:
        parsed = urlsplit(value)
        if (parsed.scheme == "https" and parsed.hostname and parsed.username is None
                and parsed.password is None and not parsed.fragment
                and (parsed.port is None or parsed.port > 0)):
            return value
    except ValueError:
        pass
    raise ValueError("SOC_WEBHOOK_URL phải là URL HTTPS hợp lệ.")


def positive_setting(name, default):
    try:
        number = int(os.getenv(name, str(default)))
        if 0 < number <= 10_000_000:
            return number
    except ValueError:
        pass
    raise ValueError(f"{name} phải là số nguyên dương.")


@dataclass(frozen=True)
class Settings:
    user: str
    password_hash: str
    secret: str
    index_user: str
    index_password: str
    api_user: str
    api_password: str
    index_url: str = "https://wazuh.indexer:9200"
    manager_url: str = "https://wazuh.manager:55000"
    index_ca: str = "/run/soc/indexer-ca.pem"
    manager_ca: str = "/run/soc/tls/manager-ca.pem"
    manager_tls_name: str = "localhost"
    manager_insecure: bool = False
    health: Path = Path("/run/soc/ai/health.json")
    db: Path = Path("/data/triage.db")
    rules: Path = ROOT / "wazuh/rules/local_rules.xml"
    dashboard_url: str = "https://wazuh.dashboard:18443"
    webhook_url: str = ""
    webhook_chat_id: str = ""
    lag_warn: int = 60
    lag_critical: int = 300
    backlog_warn: int = 1000
    backlog_critical: int = 10000
    health_stale: int = 120

    def __post_init__(self):
        webhook_endpoint(self.webhook_url)
        endpoint(self.dashboard_url)
        if not 0 < self.lag_warn < self.lag_critical or not 0 < self.backlog_warn < self.backlog_critical:
            raise ValueError("Ngưỡng cảnh báo pipeline phải nhỏ hơn ngưỡng nghiêm trọng.")
        if self.webhook_url and urlsplit(self.webhook_url).hostname == "api.telegram.org" and not self.webhook_chat_id:
            raise ValueError("Cần SOC_WEBHOOK_CHAT_ID cho Telegram.")

    @classmethod
    def from_env(cls):
        required = (
            "SOC_CONSOLE_USER", "SOC_CONSOLE_PASSWORD_HASH", "SOC_SESSION_SECRET",
            "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD", "WAZUH_API_USER", "WAZUH_API_PASSWORD",
        )
        values = [os.getenv(key, "") for key in required]
        if missing := [key for key, value in zip(required, values) if not value]:
            raise ValueError("Thiếu biến môi trường: " + ", ".join(missing))
        if len(values[2]) < 43:
            raise ValueError("SOC_SESSION_SECRET phải được tạo từ ít nhất 32 byte ngẫu nhiên.")
        tls_name = os.getenv("SOC_MANAGER_TLS_NAME", "localhost")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}", tls_name):
            raise ValueError("SOC_MANAGER_TLS_NAME không hợp lệ.")
        return cls(
            *values,
            index_url=endpoint(os.getenv("WAZUH_INDEXER_URL", cls.index_url)),
            manager_url=endpoint(os.getenv("WAZUH_MANAGER_URL", cls.manager_url)),
            index_ca=os.getenv("WAZUH_INDEXER_CA", cls.index_ca),
            manager_ca=os.getenv("SOC_MANAGER_CA", cls.manager_ca),
            manager_tls_name=tls_name,
            manager_insecure=os.getenv("SOC_MANAGER_INSECURE") == "1",
            health=Path(os.getenv("SOC_AI_HEALTH", str(cls.health))),
            db=Path(os.getenv("SOC_TRIAGE_DB", str(cls.db))),
            rules=Path(os.getenv("SOC_RULES", str(cls.rules))),
            dashboard_url=endpoint(os.getenv("SOC_WAZUH_DASHBOARD_PUBLIC_URL", cls.dashboard_url)),
            webhook_url=os.getenv("SOC_WEBHOOK_URL", "").strip(),
            webhook_chat_id=os.getenv("SOC_WEBHOOK_CHAT_ID", "").strip(),
            lag_warn=positive_setting("SOC_AI_LAG_WARN", cls.lag_warn),
            lag_critical=positive_setting("SOC_AI_LAG_CRITICAL", cls.lag_critical),
            backlog_warn=positive_setting("SOC_AI_BACKLOG_WARN", cls.backlog_warn),
            backlog_critical=positive_setting("SOC_AI_BACKLOG_CRITICAL", cls.backlog_critical),
            health_stale=positive_setting("SOC_AI_HEALTH_STALE", cls.health_stale),
        )
