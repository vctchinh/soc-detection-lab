from datetime import timedelta


INCIDENT_FIELDS = [
    "campaign_id", "configuration", "severity_max", "session_anomaly_max", "src", "hosts", "families",
    "rule_ids", "ai.priority_band", "ai.priority_key", "first_seen", "last_seen", "members", "lane",
]
SESSION_FIELDS = ("s_families", "s_ports", "s_hosts", "s_stage_max", "s_stage_ups",
                  "s_burst", "s_max_rank5", "s_rate_per_min")
AI_FIELDS = [
    "alert_id", "@timestamp", "scored_at", "campaign_id", "severity", "session_anomaly",
    *[f"ai.session_features.{name}" for name in SESSION_FIELDS],
]
ALERT_FIELDS = [
    "id", "timestamp", "agent.id", "agent.name", "agent.ip", "rule.id", "rule.level", "rule.description",
    "rule.mitre.id", "rule.mitre.technique", "rule.mitre.tactic", "data.srcip", "data.src_ip", "full_log",
]
INCIDENT_SORT = [
    {"ai.priority_key": "desc"}, {"session_anomaly_max": "desc"}, {"first_seen": "asc"}, {"campaign_id": "asc"},
]
ALERT_SORT = [{"timestamp": "desc"}, {"id": "asc"}]
TIMELINE_SORT = [{"@timestamp": "asc"}, {"alert_id": "asc"}]
G = {"term": {"configuration": "G"}}
CHANGE_SORT = [{"last_seen": "asc"}, {"campaign_id": "asc"}]
CHANGE_FIELDS = ["campaign_id", "last_seen", "first_seen", "ai.priority_band", "severity_max", "src", "hosts", "members"]


def term(field, value):
    return {"term": {field: value}}


def dates(field, start, end):
    return {"range": {field: {"gte": start.isoformat(), "lt": end.isoformat()}}}


def search(filters, fields, sort, size, after=None, excluded=None):
    selection = {"filter": filters}
    if excluded:
        selection["must_not"] = excluded
    body = {"query": {"bool": selection}, "_source": fields, "sort": sort, "size": size}
    if after is not None:
        body["search_after"] = after
    return body


def incident_window(bounds):
    start, end = bounds
    return [G, {"range": {"last_seen": {"gte": start.isoformat()}}},
            {"range": {"first_seen": {"lt": end.isoformat()}}}]


def id_batches(ids):
    return [{"terms": {"campaign_id": ids[i:i + 5000]}} for i in range(0, len(ids), 5000)]


def incident_query(params, bounds, size, after=None, triage_ids=None, others=()):
    filters = incident_window(bounds)
    for field, value in (("ai.priority_band", params.band), ("hosts", params.host), ("src", params.src)):
        if value is not None:
            filters.append(term(field, str(value)))
    excluded = id_batches(others)
    if triage_ids is not None:
        batches = id_batches(triage_ids)
        if params.triage == "new":
            excluded.extend(batches)
        elif batches:
            filters.append({"bool": {"should": batches, "minimum_should_match": 1}})
        else:
            filters.append({"match_none": {}})
    return search(filters, INCIDENT_FIELDS, INCIDENT_SORT, size, after, excluded)


def alert_query(params, bounds, size, after=None):
    filters = [dates("timestamp", *bounds)]
    for field, value in (("agent.id" if (params.agent or "").isdigit() else "agent.name", params.agent),
                         ("rule.id", params.rule_id), ("rule.mitre.id", params.mitre)):
        if value is not None:
            filters.append(term(field, value))
    if params.level is not None:
        filters.append({"range": {"rule.level": {"gte": params.level}}})
    if params.src is not None:
        filters.append({"bool": {"should": [term(name, str(params.src)) for name in ("data.srcip", "data.src_ip")],
                                 "minimum_should_match": 1}})
    if params.keyword:
        # The analyzer receives the literal string. Lucene operators are never parsed as query syntax.
        filters.append({"match_phrase": {"full_log": {"query": params.keyword, "zero_terms_query": "none"}}})
    return search(filters, ALERT_FIELDS, ALERT_SORT, size, after)


def incident_detail(campaign_id):
    return search([G, term("campaign_id", campaign_id)], INCIDENT_FIELDS, INCIDENT_SORT, 1)


def timeline(campaign_id, size, after):
    return search([G, term("campaign_id", campaign_id)], AI_FIELDS, TIMELINE_SORT, size, after)


def original_alerts(ids, fields=ALERT_FIELDS):
    return search([{"terms": {"id": ids}}], fields, ALERT_SORT, len(ids))


def incidents_by_id(ids):
    return search([G, {"terms": {"campaign_id": ids}}], INCIDENT_FIELDS, INCIDENT_SORT, len(ids))


def incident_changes(bounds, size, after=None, local_ids=(), high_only=False):
    marked = [dates("last_seen", *bounds), *id_batches(local_ids)]
    filters = [G, {"bool": {"should": marked, "minimum_should_match": 1}}]
    if high_only:
        filters.append({"terms": {"ai.priority_band": ["critical", "high"]}})
    return search(filters, CHANGE_FIELDS, CHANGE_SORT, min(size, 201), after)


def explanation_alert(campaign_id):
    sort = [{"session_anomaly": "desc"}, *TIMELINE_SORT]
    return search([G, term("campaign_id", campaign_id), {"exists": {"field": "session_anomaly"}}], AI_FIELDS, sort, 1)


def explanation_percentiles(now, values):
    aggs = {}
    for name in SESSION_FIELDS:
        if name not in values:
            continue
        field = f"ai.session_features.{name}"
        aggs[name] = {
            "filter": {"exists": {"field": field}},
            "aggs": {"rank": {"percentile_ranks": {"field": field, "values": [values[name]], "keyed": False}}},
        }
    return {"size": 0, "query": {"bool": {"filter": [G, dates("@timestamp", now - timedelta(days=7), now)]}}, "aggs": aggs}


def actors(bounds, size, after=None, kind=None, value=None):
    filters = incident_window(bounds)
    if kind == "src":
        filters.append(term("src", value))
    elif kind == "host":
        filters.extend([
            term("hosts", value),
            {"bool": {"should": [{"bool": {"must_not": [{"exists": {"field": "src"}}]}}, term("src", "")],
                      "minimum_should_match": 1}},
        ])
    sort = [{"first_seen": "asc"}, {"campaign_id": "asc"}] if kind else INCIDENT_SORT
    return search(filters, INCIDENT_FIELDS, sort, min(size, 200), after)


def actor_alerts(ids, bounds, size):
    return search([G, {"terms": {"campaign_id": ids}}, dates("@timestamp", *bounds)],
                  ["alert_id", "@timestamp", "campaign_id", "severity", "session_anomaly"],
                  TIMELINE_SORT, min(size, 200))


def triage_scope(params, bounds, size, after):
    filters = incident_window(bounds)
    if params.band:
        filters.append(term("ai.priority_band", params.band))
    return search(filters, ["campaign_id", "first_seen"], INCIDENT_SORT, min(size, 200), after)


def pipeline_volume(start, end, ai):
    field = "scored_at" if ai else "timestamp"
    filters = [dates(field, start, end)]
    if ai:
        filters.append(G)
    return {
        "size": 0, "track_total_hits": True, "query": {"bool": {"filter": filters}},
        "aggs": {"per_interval": {"date_histogram": {
            "field": field, "fixed_interval": "5m", "min_doc_count": 0,
            "extended_bounds": {"min": start.isoformat(), "max": (end - timedelta(milliseconds=1)).isoformat()},
        }}},
    }


def latest_alerts(agent_id):
    return search([term("agent.id", agent_id)], ALERT_FIELDS, ALERT_SORT, 10)


def overview(start, end, ai):
    field = "last_seen" if ai else "timestamp"
    filters = [dates(field, start, end)]
    if ai:
        filters.append(G)
    return {
        "size": 0, "track_total_hits": True, "query": {"bool": {"filter": filters}},
        "aggs": {"distribution": {"terms": {"field": "ai.priority_band" if ai else "rule.level", "size": 20}}},
    }


def rule_counts(rule_ids, now):
    return {
        "size": 0, "query": {"bool": {"filter": [
            dates("timestamp", now - timedelta(days=7), now), {"terms": {"rule.id": rule_ids}},
        ]}},
        "aggs": {"rules": {
            "terms": {"field": "rule.id", "size": max(1, len(rule_ids))},
            "aggs": {"last_day": {"filter": dates("timestamp", now - timedelta(days=1), now)}},
        }},
    }
