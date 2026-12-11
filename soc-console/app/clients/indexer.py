from .common import ServiceError, client, request


ALERTS = "wazuh-alerts-4.x-*"
AI_ALERTS = "wazuh-ai-alerts-*"
INCIDENTS = "wazuh-ai-incidents"


class Indexer:
    def __init__(self, settings, transport=None):
        self.http = client(settings.index_url, settings.index_ca, transport=transport,
                           auth=(settings.index_user, settings.index_password))

    async def search(self, index, body):
        if index not in (ALERTS, AI_ALERTS, INCIDENTS):
            raise ValueError("Index nằm ngoài danh sách cho phép.")
        result = await request(
            self.http, "Indexer", "POST", f"/{index}/_search",
            params={"allow_no_indices": "true", "ignore_unavailable": "true",
                    "allow_partial_search_results": "false", "cancel_after_time_interval": "10s"},
            json={"timeout": "10s", **body},
        )
        try:
            if result["timed_out"]:
                raise ServiceError("Indexer", 504)
            if result["_shards"]["failed"] or not isinstance(result["hits"]["hits"], list):
                raise ServiceError("Indexer")
        except (KeyError, TypeError):
            raise ServiceError("Indexer") from None
        return result
