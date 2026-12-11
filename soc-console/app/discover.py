from urllib.parse import quote


PATTERN_FIELDS = ("agent.name", "data.srcip", "rule.id")
INDEX_PATTERN = "wazuh-alerts-*"


def rison(value):
    if value is None:
        return "!n"
    if isinstance(value, dict):
        return "(" + ",".join(f"{rison(key)}:{rison(item)}" for key, item in value.items()) + ")"
    if isinstance(value, list):
        return "!(" + ",".join(rison(item) for item in value) + ")"
    if isinstance(value, bool):
        return "!t" if value else "!f"
    return "'" + str(value).replace("!", "!!").replace("'", "!'") + "'"


def discover_url(base, start, end, filters):
    clauses = []
    for field in PATTERN_FIELDS:
        if value := filters.get(field):
            clauses.append({
                "$state": {"store": "appState"},
                "meta": {"alias": None, "disabled": False, "index": INDEX_PATTERN, "key": field,
                         "negate": False, "params": {"query": value}, "type": "phrase"},
                "query": {"match_phrase": {field: value}},
            })
    global_state = {"time": {"from": start, "to": end}}
    app_state = {"index": INDEX_PATTERN, "filters": clauses, "query": {"language": "kuery", "query": ""}}
    return f"{base}/app/discover#/?_g={quote(rison(global_state), safe='')}&_a={quote(rison(app_state), safe='')}"
