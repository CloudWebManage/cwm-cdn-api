"""Read-only hourly telemetry. Never accept a namespace or MetricsQL from the client."""
import hashlib
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse
import requests

from . import config

router = APIRouter()
COUNTERS = {
    "cdn_http_requests_total:1h_increase": "requests",
    "cdn_http_response_bytes_total:1h_increase": "responseBytes",
}
COVERAGE = {
    "cdn_scrape:1h_count_series": "targets",
    "cdn_scrape:1h_count_samples": "observations",
    "cdn_scrape:1h_sum_samples": "successful",
    "cdn_metrics_ready:1h_sum_samples": "instrumented",
}
OUTCOMES = {"HIT", "MISS", "EXPIRED", "STALE", "UPDATING", "REVALIDATED", "BYPASS", "unknown"}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


def fetch(settings, query, end):
    url = urlsplit(settings["url"])
    token = settings["readToken"]
    if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment or not token:
        raise ValueError
    with requests.Session() as session:
        session.trust_env = False
        with session.get(settings["url"].rstrip("/") + "/api/v1/query",
                         params={"query": query, "time": end},
                         headers={"Authorization": "Bearer " + token},
                         stream=True, allow_redirects=False, timeout=(2, 5)) as response:
            if response.status_code != 200:
                raise ValueError
            body = bytearray()
            for chunk in response.iter_content(65536):
                body.extend(chunk)
                if len(body) > 2_000_000:
                    raise ValueError
    payload = json.loads(body)
    if (payload["status"] != "success" or payload.get("isPartial") or payload.get("warnings")
            or payload["data"]["resultType"] != "matrix"):
        raise ValueError
    return payload["data"]["result"]


def hourly(settings, grant, hours, now):
    tenant, clusters = grant["namespace"], grant["clusters"]
    if not (NAME.fullmatch(tenant) and isinstance(clusters, list) and 1 <= len(clusters) <= 12
            and all(NAME.fullmatch(c) for c in clusters)):
        raise ValueError
    # Only closed UTC hours entirely within this tenant's ownership period.
    end = now // 3600 * 3600
    start = max(end - hours * 3600, ((grant["validFrom"] + 3599) // 3600) * 3600)
    if start >= end:
        return []
    names = "|".join([*COUNTERS, *COVERAGE])
    cluster_filter = "|".join(clusters)
    selector = (f'{{__name__=~"{names}",namespace="{tenant}",cluster=~"{cluster_filter}",'
                f'job="tenant",layer=~"front|"}}[{end-start}s]')
    windows = {(pop, t): {"cluster": pop, "end": t, "start": t - 3600, "coverage": {}, "groups": {}}
               for t in range(start + 3600, end + 1, 3600) for pop in clusters}
    for series in fetch(settings, selector, end):
        labels = series["metric"]
        name = labels["__name__"]
        if labels["namespace"] != tenant or labels["job"] != "tenant" or labels["cluster"] not in clusters:
            raise ValueError
        for timestamp, raw in series["values"]:
            window = windows[labels["cluster"], timestamp]
            value = float(raw)
            if not value.is_integer() or value < 0:
                raise ValueError
            if name in COUNTERS:
                status, cache = labels["status_class"], labels["cache_status"]
                if labels["layer"] != "front" or not re.fullmatch("[1-5]xx|other", status) or cache not in OUTCOMES:
                    raise ValueError
                field = COUNTERS[name]
                group = window["groups"].setdefault((status, cache), {"statusClass": status, "cacheStatus": cache})
            else:
                field = COVERAGE[name]
                group = window["coverage"]
            if field in group:
                raise ValueError
            group[field] = int(value)
    for window in windows.values():
        coverage = window["coverage"]
        expected = 60 * coverage.get("targets", 0)
        groups = window.pop("groups")
        window["records"] = [groups[k] for k in sorted(groups)]
        window["scrapeCoverage"] = "missing" if not coverage else "partial"
        if (expected and all(coverage.get(k) == expected for k in ("observations", "successful", "instrumented"))
                and all("requests" in g and "responseBytes" in g for g in groups.values())):
            window["scrapeCoverage"] = "observed"
    return list(windows.values())


@router.get("/metrics/hourly")
def metrics_hourly(request: Request, hours: int = Query(default=1, ge=1, le=24)):
    path = os.getenv("CWM_METRICS_PANEL_CONFIG")
    if not path or not config.IS_PRIMARY:
        raise HTTPException(404)
    if set(request.query_params) - {"hours"}:
        raise HTTPException(400, "Only hours is supported")
    auth = request.headers.get("authorization", "")
    if not re.fullmatch(r"Bearer [A-Za-z0-9_-]{32,128}", auth):
        raise HTTPException(401)
    digest = hashlib.sha256(auth[7:].encode()).hexdigest()
    now = int(time.time())
    try:
        settings = json.loads(Path(path).read_text())
        grant = settings["grants"].get(digest)
        # A JSON boolean compares like an integer and could grant pre-ownership hours.
        if (not isinstance(grant, dict)
                or type(grant.get("validFrom")) is not int or type(grant.get("expires")) is not int
                or not 0 <= grant["validFrom"] <= now < grant["expires"]):
            raise HTTPException(403)
        windows = hourly(settings, grant, hours, now)
        return JSONResponse({"hours": windows}, headers={"Cache-Control": "private, no-store"})
    except HTTPException:
        raise
    except Exception:
        # The app's generic error handler includes tracebacks. Never pass through
        # an upstream exception, secret file contents, or an aggregator response.
        raise HTTPException(503, "Metrics unavailable") from None
