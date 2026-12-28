import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from cwm_cdn_api import metrics_panel as panel
from cwm_cdn_api.app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(panel.config, "IS_PRIMARY", True)
    path = tmp_path / "config.json"
    monkeypatch.setenv("CWM_METRICS_PANEL_CONFIG", str(path))
    grant = {"namespace": "demo", "clusters": ["pop-a", "pop-b"], "validFrom": 3601, "expires": 20000}
    path.write_text(json.dumps({"grants": {hashlib.sha256(b"a"*40).hexdigest(): grant},
                                "url": "https://example.invalid", "readToken": "private"}))
    monkeypatch.setattr(panel, "time", type("Clock", (), {"time": lambda: 11200}))
    return TestClient(app(), headers={"Authorization": "Bearer " + "a"*40})


def series(name, value, **labels):
    return {"metric": {"__name__": name, "namespace": "demo", "cluster": "pop-a", "job": "tenant", **labels},
            "values": [[10800, str(value)]]}


def test_tenant_hourly(client, monkeypatch):
    def fetch(settings, query, end):
        assert 'namespace="demo",cluster=~"pop-a|pop-b"' in query
        assert query.endswith('[3600s]') and end == 10800
        dims = dict(layer="front", status_class="2xx", cache_status="HIT")
        return [series(k, 1 if v == "targets" else 60) for k, v in panel.COVERAGE.items()] + [
            series(k, n, **dims) for k, n in zip(panel.COUNTERS, [15, 150])]
    monkeypatch.setattr(panel, "fetch", fetch)
    res = client.get("/metrics/hourly?hours=24")
    assert res.status_code == 200 and "no-store" in res.headers["cache-control"]
    a, b = res.json()["hours"]
    assert a["start"] == 7200 and a["scrapeCoverage"] == "observed"
    assert a["records"] == [{"requests": 15, "responseBytes": 150, "cacheStatus": "HIT", "statusClass": "2xx"}]
    assert b["scrapeCoverage"] == "missing" and b["records"] == []
    assert "private" not in res.text


def test_panel_denies_unscoped_reads(client, monkeypatch):
    assert client.get("/metrics/hourly", headers={"Authorization": ""}).status_code == 401
    assert client.get("/metrics/hourly", headers={"Authorization": "Bearer " + "b"*40}).status_code == 403
    assert client.get("/metrics/hourly?namespace=other").status_code == 400
    assert client.get("/metrics/hourly?hours=25").status_code == 422
    monkeypatch.delenv("CWM_METRICS_PANEL_CONFIG")
    assert client.get("/metrics/hourly").status_code == 404


@pytest.mark.parametrize("labels", [{"namespace": "other"}, {"cluster": "other"}, {"layer": "origin"},
                                     {"cache_status": "sensitive"}])
def test_bad_upstream_is_redacted(client, monkeypatch, labels):
    dims = {"layer": "front", "status_class": "2xx", "cache_status": "HIT", **labels}
    monkeypatch.setattr(panel, "fetch", lambda *_: [series(next(iter(panel.COUNTERS)), 1, **dims)])
    res = client.get("/metrics/hourly")
    assert res.status_code == 503 and res.json() == {"detail": "Metrics unavailable"}


def test_partial_and_failure(client, monkeypatch):
    monkeypatch.setattr(panel, "fetch", lambda *_: [series("cdn_scrape:1h_sum_samples", 59)])
    assert client.get("/metrics/hourly").json()["hours"][0]["scrapeCoverage"] == "partial"
    def fail(*_):
        raise RuntimeError("private")
    monkeypatch.setattr(panel, "fetch", fail)
    res = client.get("/metrics/hourly")
    assert res.status_code == 503 and "private" not in res.text


def test_grant_expiry_and_role(client, monkeypatch):
    monkeypatch.setattr(panel, "time", type("Clock", (), {"time": lambda: 20000}))
    assert client.get("/metrics/hourly").status_code == 403
    monkeypatch.setattr(panel.config, "IS_PRIMARY", False)
    assert client.get("/metrics/hourly").status_code == 404


@pytest.mark.parametrize("status", [200, 302])
def test_read_gateway_credentials_stay_server_side(client, monkeypatch, status):
    def get(session, url, **kwargs):
        assert not session.trust_env and kwargs["allow_redirects"] is False
        assert url == "https://example.invalid/api/v1/query"
        assert kwargs["headers"] == {"Authorization": "Bearer private"}
        assert "private" not in str(kwargs["params"])
        assert 'namespace="demo"' in kwargs["params"]["query"]
        assert kwargs["params"]["time"] == 10800
        response = panel.requests.Response()
        response.status_code = status
        response._content = b'{"status":"success","data":{"resultType":"matrix","result":[]}}'
        response._content_consumed = True
        return response

    monkeypatch.setattr(panel.requests.Session, "get", get)
    res = client.get("/metrics/hourly")
    assert res.status_code == (200 if status == 200 else 503)
    assert "private" not in res.text


@pytest.mark.parametrize("field,value", [
    ("validFrom", False), ("validFrom", True), ("validFrom", -1),
    ("validFrom", 3600.1), ("expires", 20000.5),
])
def test_invalid_grant_times_deny_before_query(client, tmp_path, monkeypatch, field, value):
    path = tmp_path / "config.json"
    settings = json.loads(path.read_text())
    grant = next(iter(settings["grants"].values()))
    grant[field] = value
    path.write_text(json.dumps(settings))
    monkeypatch.setattr(panel, "fetch", lambda *_: pytest.fail("invalid grant reached the gateway"))
    assert client.get("/metrics/hourly?hours=24").status_code == 403
