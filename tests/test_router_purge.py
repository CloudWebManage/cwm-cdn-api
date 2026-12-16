import orjson
import pytest

from cwm_cdn_api import router


@pytest.mark.asyncio
async def test_purge_endpoint_calls_runtime_without_feature_gate(monkeypatch):
    async def fake_get_tenant_object(name):
        return True, {"spec": {"domains": [{"name": "example.com"}]}}

    async def fake_purge_local(operation_id, tenant_name, selectors=None, everything=False):
        return {"popId": "local", "status": "success", "success": True}

    async def fake_secondaries(*args, **kwargs):
        return []

    monkeypatch.setattr(router.config, "IS_PRIMARY", True)
    monkeypatch.setattr(router.api, "get_tenant_object", fake_get_tenant_object)
    monkeypatch.setattr(router.purge_api, "purge_local", fake_purge_local)
    monkeypatch.setattr(router.purge_api, "propagate_to_secondaries", fake_secondaries)
    response = await router._purge_response("tenant", {}, "", everything=True)
    body = orjson.loads(response.body)
    assert response.status_code == 200
    assert body["success"] is True
    assert body["accepted"] is True
    assert body["results"] == [{
        "pop": "local",
        "popId": "local",
        "status": "success",
        "purgedSelectors": 0,
        "message": "",
        "success": True,
    }]


@pytest.mark.asyncio
async def test_secondary_purge_requires_non_empty_primary_key(monkeypatch):
    monkeypatch.setattr(router.config, "IS_PRIMARY", False)
    monkeypatch.setattr(router.config, "ALLOWED_PRIMARY_KEY", "")
    response = await router._purge_response("tenant", {}, "", everything=True)
    assert response.status_code == 403
    assert orjson.loads(response.body)["success"] is False


@pytest.mark.parametrize("mismatch", [None, "operationId", "scope", "tenant", "shards"])
async def test_full_purge_requires_matching_acknowledgements_in_all_regions(monkeypatch, mismatch):
    import requests

    async def tenant(name):
        return True, {"spec": {}}

    calls = {}

    def post(url, *, json, **kwargs):
        calls[url] = json
        if url.endswith("/internal/purge"):
            data = {"success": True, "selectorsApplied": 1}
        else:
            data = {**json, "tenant": "site", "success": True, "status": "success",
                    "pops": [{"shards": [{"success": True, "selectorsApplied": 1}]}]}
            if url.startswith("http://uk") and mismatch:
                if mismatch == "shards":
                    data["pops"][0]["shards"][0]["selectorsApplied"] = 0
                else:
                    data[mismatch] = "wrong"
        response = requests.Response()
        response.status_code = 200
        response.headers["content-type"] = "application/json"
        response._content = orjson.dumps(data)
        return response

    monkeypatch.setattr(router.api, "get_tenant_object", tenant)
    monkeypatch.setattr(router.config, "IS_PRIMARY", True)
    monkeypatch.setattr(router.config, "ALLOWED_PRIMARY_KEY", "test")
    monkeypatch.setattr(router.config, "CACHE_ADMIN_ENDPOINTS", "eu=http://eu")
    monkeypatch.setattr(router.config, "CACHE_ADMIN_BEARER_TOKEN", "test")
    monkeypatch.setattr(router.config, "SECONDARIES_JSON", '[{"name":"uk","url":"http://uk"},{"name":"us","url":"http://us"}]')
    monkeypatch.setattr(router.purge_api.requests, "post", post)
    response = await router.purge_everything("site", body={})
    result = orjson.loads(response.body)
    assert response.status_code == (207 if mismatch else 200)
    assert result["success"] is (not mismatch)
    assert result["results"][1]["status"] == ("failed" if mismatch else "success")
    assert result["results"][1]["purgedSelectors"] == (0 if mismatch else 1)
    assert calls["http://eu/internal/purge"]["scope"] == "everything"
    for pop in ["uk", "us"]:
        assert calls[f"http://{pop}/purge-everything"] == {"scope": "everything", "operationId": result["operationId"]}
