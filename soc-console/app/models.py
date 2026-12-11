from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator


AgentID = Annotated[str, StringConstraints(pattern=r"^[0-9]{3,8}$")]
CampaignID = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,180}$")]
Term = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$")]
State = Literal["new", "in_progress", "resolved", "false_positive"]
Band = Literal["critical", "high", "elevated", "normal"]
OVERVIEW_PERIODS = {"1h": timedelta(hours=1), "24h": timedelta(days=1), "7d": timedelta(days=7)}


def unscoped_ip(value):
    if isinstance(value, IPv6Address) and value.scope_id is not None:
        raise ValueError("Địa chỉ IP nguồn không kèm zone ID.")
    return value


SourceIP = Annotated[IPv4Address | IPv6Address, AfterValidator(unscoped_ip)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Window(Input):
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None

    @model_validator(mode="after")
    def check_window(self):
        if (self.start is None) != (self.end is None):
            raise ValueError("Cần nhập cả thời điểm bắt đầu và kết thúc.")
        if self.start is not None:
            if not timedelta(0) < self.end - self.start <= timedelta(days=30):
                raise ValueError("Khoảng thời gian phải lớn hơn 0 và tối đa 30 ngày.")
        return self

    def bounds(self):
        end = self.end or datetime.now(timezone.utc)
        return (self.start or end - timedelta(days=1)).astimezone(timezone.utc), end.astimezone(timezone.utc)


class OverviewWindow(Window):
    period: Literal["1h", "24h", "7d", "custom"] | None = None

    @model_validator(mode="after")
    def check_period(self):
        if self.period == "custom" and self.start is None:
            raise ValueError("Cần nhập hai mốc cho khoảng tùy chọn.")
        if self.period in OVERVIEW_PERIODS and self.start is not None:
            raise ValueError("Chọn khoảng có sẵn hoặc nhập hai mốc thời gian.")
        return self

    def bounds(self):
        if self.start is not None:
            return super().bounds()
        end = datetime.now(timezone.utc)
        return end - OVERVIEW_PERIODS[self.period or "24h"], end


class Page(Window):
    limit: int = Field(default=25, ge=1, le=100)
    cursor: str | None = Field(default=None, max_length=4000)


class Incidents(Page):
    band: Band | None = None
    host: Term | None = None
    src: SourceIP | None = None
    triage: State | None = None
    mine: bool = False


class Changes(Input):
    since: AwareDatetime
    cursor: str | None = Field(default=None, max_length=4000)


class Actors(Window):
    limit: int = Field(default=25, ge=1, le=100)


class TriageMetrics(Window):
    band: Band | None = None


class Alerts(Page):
    agent: Term | None = None
    rule_id: Annotated[str, StringConstraints(pattern=r"^[0-9]{1,12}$")] | None = None
    level: int | None = Field(default=None, ge=0, le=16)
    src: SourceIP | None = None
    mitre: Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")] | None = None
    keyword: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f]+$")] | None = None


class Timeline(Input):
    limit: int = Field(default=50, ge=1, le=100)
    cursor: str | None = Field(default=None, max_length=4000)


class AgentPage(Input):
    offset: int = Field(default=0, ge=0, le=100_000)
    limit: int = Field(default=50, ge=1, le=100)


class Login(Input):
    user: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=512)


class Triage(Input):
    state: State | None = None
    note: str | None = Field(default=None, max_length=2000)
    assignee: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64,
                                               pattern=r"^[^\x00-\x1f\x7f]*$")] | None = None
    revision: int = Field(ge=0)

    @model_validator(mode="after")
    def changed(self):
        if self.state is self.note is self.assignee is None:
            raise ValueError("Cần ít nhất một thay đổi triage.")
        return self


class TriageItem(Triage):
    campaign_id: CampaignID


class BulkTriage(Input):
    items: list[TriageItem] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def unique_ids(self):
        if len({item.campaign_id for item in self.items}) != len(self.items):
            raise ValueError("Incident bị lặp trong yêu cầu triage.")
        return self


class Phase(Window):
    start: AwareDatetime
    end: AwareDatetime
    name: Term


class Holdout(Window):
    start: AwareDatetime
    end: AwareDatetime
    agent_id: AgentID
    phases: list[Phase] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def check_phases(self):
        ordered = sorted(self.phases, key=lambda phase: phase.start)
        if any(p.start < self.start or p.end > self.end for p in ordered):
            raise ValueError("Mỗi bước phải nằm trọn trong cửa sổ holdout.")
        if any(a.end > b.start for a, b in zip(ordered, ordered[1:])):
            raise ValueError("Các bước holdout không được chồng lấn.")
        return self
