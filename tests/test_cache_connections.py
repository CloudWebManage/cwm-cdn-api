"""Exercise the rendered proxies and count real connections on loopback only."""
import json
import os
from pathlib import Path
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(os.getenv("CDN_LOCAL_FIXTURES") != "1", reason="requires local Docker image")
def test_cache_connections(tenant_nginx_entrypoint, cache_nginx_entrypoint, monkeypatch, tmp_path):
    monkeypatch.setattr(tenant_nginx_entrypoint, "CDN_CACHE_ROUTER", "http://127.0.0.1:8080")
    tenant = tenant_nginx_entrypoint.get_default_conf(str(tmp_path), {
        "TENANT_NAME": "tenant1", "D0_NAME": "test1.example.com",
        "D0_TLS_MODE": "letsencrypt", "D0_CERT_PATH": "/tmp/test.crt", "D0_KEY_PATH": "/tmp/test.key",
        "O0_URL": "http://127.0.0.1:8083", "O0_HEALTHCHECK_ENABLED": "false",
        "TENANT_POLICY_JSON": '{"cache":{"bypassOnCookie":true}}',
        "NGINX_RESOLVER_CONFIG": "resolver 127.0.0.1 ipv6=off;",
    })
    router = cache_nginx_entrypoint.get_router_default_conf({
        # 8082 deliberately refuses connections. Exercise consistent-hash failover.
        "NGINX_UPSTREAM_CACHE_SERVERS": "server 127.0.0.1:8081 fail_timeout=1s; server 127.0.0.1:8082 fail_timeout=60s;",
        "NGINX_LOCATION_CONFIGS": """
            add_header X-Router-Connection $connection always;
            add_header X-Router-Host $http_host always;
            add_header X-Peers $upstream_addr always;
            add_header X-Peer-Status $upstream_status always;
            proxy_read_timeout 250ms;
        """,
    }).replace("listen       80;", "listen       8080;")
    config = """
load_module modules/ngx_http_brotli_filter_module.so;
worker_processes 1;
events {}
http {
    access_log off;
    lua_package_path "/tmp/?.lua;;";
    server {
        listen 8081;
        add_header X-Shard-Connection $connection;
        location / { return 200 "$http_x_cwmcdn_tenant_name|$request_uri|$http_authorization"; }
        location /slow { content_by_lua_block { ngx.sleep(1) } }
    }
    server {
        listen 8083;
        return 200 "origin|$http_host";
    }
""" + tenant + router + "}"
    files = {"test.conf": config, "test.crt": (ROOT / "tests/test1.example.com.crt").read_text(),
             "test.key": (ROOT / "tests/test1.example.com.key").read_text()}
    for name in ("origin_health.lua", "origin_balancer.lua", "cwm_policy.lua", "cache_ttl.lua"):
        files[name] = (ROOT / "lua" / name).read_text()
    image = os.getenv("LOCAL_CDN_TENANT_IMAGE") or subprocess.check_output(
        ["docker", "build", "--pull=false", "-q", "-f", "tenant-nginx/Dockerfile", "."],
        cwd=ROOT, text=True,
    ).strip()
    result = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "-i", "--network", "none",
         "--entrypoint", "python3", image, "-c", CHECK],
        input=json.dumps(files), text=True, capture_output=True, timeout=40,
    )
    assert result.returncode == 0, result.stdout + result.stderr


CHECK = r"""
import http.client, json, subprocess, sys, time
from pathlib import Path
for name, data in json.load(sys.stdin).items():
    Path("/tmp", name).write_text(data)
subprocess.run(["nginx", "-c", "/tmp/test.conf", "-t"], check=True)
subprocess.run(["nginx", "-c", "/tmp/test.conf"], check=True)

def request(path, method="GET", status=200, **headers):
    client = http.client.HTTPConnection("127.0.0.1", timeout=3)
    client.request(method, path, headers={"Host": "test1.example.com", "Connection": "close", **headers})
    response = client.getresponse()
    body = response.read().decode()
    client.close()
    assert response.status == status, (response.status, body)
    return response.headers, body

def ids(headers):
    return (headers["X-Router-Connection"], headers["X-Shard-Connection"])

peers = []
for i in range(12):
    path = "/item%2F" + str(i) + "?x=1&x=2"
    token = "Bearer fixture" if i % 2 else ""
    headers, body = request(path, Authorization=token)
    assert body == "tenant1|" + path + "|" + token, body
    assert headers["X-Router-Host"] == "127.0.0.1:8080", headers
    peers.append(headers["X-Peers"])
    if not i:
        first = ids(headers)
        assert all(first)
    assert ids(headers) == first, (first, ids(headers))
assert "127.0.0.1:8082, 127.0.0.1:8081" in peers, peers
for method, extra in (("POST", {}), ("GET", {"Cookie": "session=private"})):
    headers, body = request("/private", method, **extra)
    assert body == "origin|127.0.0.1:8083" and not any(ids(headers)), (body, headers)
slow, _ = request("/slow", status=502)
assert slow["X-Peer-Status"].startswith("504,"), slow
time.sleep(2)  # Allow the healthy peer to exit the fixture fail_timeout.
assert request("/healthy")[1] == "tenant1|/healthy|"
"""
