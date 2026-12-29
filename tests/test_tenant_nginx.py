import hashlib
import os
import ssl
import time
import json
import subprocess
from glob import glob
from pathlib import Path

import pytest
from urllib3 import HTTPSConnectionPool


TEST_TENANT_NAME = "tenant1"

TEST_TENANT = {
    "TENANT_NAME": TEST_TENANT_NAME,
}

TEST_DOMAIN0 = {
    "D0_NAME": "test1.example.com",
    "D0_CERT": "cert1",
    "D0_KEY": "key1",
}

TEST_ORIGIN0 = {
    "O0_URL": "http://origin.example.com",
}


def test_replace_keys(tenant_nginx_entrypoint):
    assert tenant_nginx_entrypoint.replace_keys(
        "hello __NAME__, welcome to __PLACE__!",
        {
            "__NAME__": "Alice",
            "__PLACE__": "Wonderland",
        }
    ) == "hello Alice, welcome to Wonderland!"


def test_parse_configs(tenant_nginx_entrypoint):
    domains, origins = tenant_nginx_entrypoint.parse_configs({
        "D0_NAME": "test1.example.com",
        "D0_CERT": "cert1",
        "D0_KEY": "key1",
        "D0_FOO": "bar1",
        "D1_NAME": "test2.example.com",
        "D1_FOO": "bar2",
        "D5_XYZ": "AAA",
        "O1_AAA": "bbb",
        "O2_BBB": "ccc",
        "PATH": "...",
        "C3_ZZZ": "...",
        "CA4_YYY": "...",
        "DA5_QQQ": "...",
        "D6_WWW": "www",
        "D6_aaa-bbb": "ccc",
        "D5_ZZZ": "zzz",
    })
    assert domains == [
        {
            "NAME": "test1.example.com",
            "CERT": "cert1",
            "KEY": "key1",
            "FOO": "bar1",
        },
        {
            "NAME": "test2.example.com",
            "FOO": "bar2",
        },
        {
            "XYZ": "AAA",
            "ZZZ": "zzz",
        },
        {
            "WWW": "www",
            "AAA-BBB": "ccc",
        },
    ]
    assert origins == [
        {
            "AAA": "bbb",
        },
        {
            "BBB": "ccc",
        },
    ]


def assert_domain_server_config(i, certs_path, cert, key):
    cert_files = set([f.split("/")[-1] for f in glob(os.path.join(certs_path, "tls*"))])
    assert f"tls{i}.crt" in cert_files
    assert f"tls{i}.key" in cert_files
    with open(os.path.join(certs_path, f"tls{i}.crt")) as f:
        assert f.read() == cert
        assert os.fstat(f.fileno()).st_mode & 0o777 == 0o600
    with open(os.path.join(certs_path, f"tls{i}.key")) as f:
        assert f.read() == key
        assert os.fstat(f.fileno()).st_mode & 0o777 == 0o600


def expected_domain_server_config(tenant_nginx_entrypoint, i, certs_path, name, tenant_name, access_log_config='access_log off;', tls_protocols='TLSv1.2 TLSv1.3', redirect=False):
    cert_path = os.path.join(certs_path, f"tls{i}.crt")
    key_path = os.path.join(certs_path, f"tls{i}.key")
    forwarding_headers = "\n        ".join([
        "proxy_set_header X-Forwarded-For $remote_addr;",
        "proxy_set_header X-Real-IP $remote_addr;",
        'proxy_set_header Forwarded "";',
    ])
    https_config = tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.DOMAIN_CONF_TEMPLATE, {
        "__PROXY_PROTOCOL__": "",
        "__FRONT_REAL_IP_CONFIG__": "",
        "__FRONT_FORWARDING_HEADERS__": forwarding_headers,
        "__SERVER_NAME__": name,
        "__CERT_PATH__": cert_path,
        "__KEY_PATH__": key_path,
        "__TLS_PROTOCOLS__": tls_protocols,
        "__TENANT_NAME__": tenant_name,
        "__SERVER_NGINX_CONFIG__": "",
        "__EXTRA_LOCATION_NGINX_CONFIG__": "",
        "__POLICY_LOCATION_NGINX_CONFIG__": "",
        "__COMPRESSION_CONFIG__": tenant_nginx_entrypoint.get_compression_config("auto"),
        "__CACHE_ROUTING_NGINX_CONFIG__": tenant_nginx_entrypoint.get_cache_routing_config(tenant_nginx_entrypoint.get_cache_config({}), tenant_name),
        "__LOCATION_NGINX_CONFIG__": "",
        "__ACCESS_LOG_CONFIG__": access_log_config,
    })
    if redirect:
        http_location_config = "return 308 https://$host$request_uri;"
    else:
        http_location_config = tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.DOMAIN_HTTP_PROXY_LOCATION_CONFIG_TEMPLATE, {
            "__FRONT_FORWARDING_HEADERS__": forwarding_headers,
            "__TENANT_NAME__": tenant_name,
            "__ACCESS_LOG_CONFIG__": access_log_config,
            "__POLICY_LOCATION_NGINX_CONFIG__": "",
            "__COMPRESSION_CONFIG__": tenant_nginx_entrypoint.get_compression_config("auto"),
            "__CACHE_ROUTING_NGINX_CONFIG__": tenant_nginx_entrypoint.get_cache_routing_config(tenant_nginx_entrypoint.get_cache_config({}), tenant_name),
        }).strip()
    http_config = tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.DOMAIN_HTTP_CONF_TEMPLATE, {
        "__FRONT_REAL_IP_CONFIG__": "",
        "__SERVER_NAME__": name,
        "__SERVER_NGINX_CONFIG__": "",
        "__EXTRA_LOCATION_NGINX_CONFIG__": "",
        "__ACME_CHALLENGE_ROOT__": tenant_nginx_entrypoint.ACME_CHALLENGE_ROOT,
        "__HTTP_LOCATION_CONFIG__": http_location_config,
        "__ACCESS_LOG_CONFIG__": access_log_config,
    })
    return "\n".join([https_config, http_config])


def test_compression_config_is_checked_at_render_time(tmp_path, tenant_nginx_entrypoint):
    domain = {"NAME": "a.test", "CERT": "c", "KEY": "k", "COMPRESSION": "auto; gzip off"}
    with pytest.raises(AssertionError, match="compression"):
        tenant_nginx_entrypoint.get_domain_server_config(0, domain, tmp_path, "demo", "access_log off;")


def test_get_domain_server_config(tmpdir, tenant_nginx_entrypoint):
    tenant_name = "tenant1"
    certs_path = tmpdir
    i, domain = 0, {}
    with pytest.raises(AssertionError, match="NAME must be set in all domain configurations"):
        tenant_nginx_entrypoint.get_domain_server_config(i, domain, certs_path, tenant_name, "access_log off;")
    domain = {
        "NAME": "test.example.com",
        "CERT": "cert1",
        "KEY": "key1",
    }
    server_config = tenant_nginx_entrypoint.get_domain_server_config(i, domain, certs_path, tenant_name, "access_log off;")
    assert_domain_server_config(i, certs_path, "cert1", "key1")
    assert server_config == expected_domain_server_config(tenant_nginx_entrypoint, i, certs_path, "test.example.com", tenant_name)
    assert "proxy_set_header X-Forwarded-Proto http;" in server_config
    assert server_config.count("proxy_pass http://cwm_cache_router;") == 2
    domain = {
        "NAME": "le.example.com",
        "TLS_MODE": "letsencrypt",
        "TLS_MIN_VERSION": "TLSv1.3",
        "TLS_MAX_VERSION": "TLSv1.3",
        "REDIRECT_HTTP_TO_HTTPS": "true",
        "CERT_PATH": "/certs/letsencrypt/0/tls.crt",
        "KEY_PATH": "/certs/letsencrypt/0/tls.key",
    }
    server_config = tenant_nginx_entrypoint.get_domain_server_config(i, domain, certs_path, tenant_name, "access_log off;")
    assert "ssl_protocols TLSv1.3;" in server_config
    assert "return 308 https://$host$request_uri;" in server_config
    assert "/.well-known/acme-challenge/" in server_config
    assert "/certs/letsencrypt/0/tls.crt" in server_config
    with pytest.raises(AssertionError, match="Unsupported TLS minVersion: TLSv1.1"):
        tenant_nginx_entrypoint.get_domain_server_config(i, {"NAME": "old.example.com", "CERT": "c", "KEY": "k", "TLS_MIN_VERSION": "TLSv1.1"}, certs_path, tenant_name, "access_log off;")
    domain["FOO"] = "bar"
    domain["BAR"] = "baz"
    with pytest.raises(AssertionError, match="Unknown domain configuration keys: FOO, BAR"):
        tenant_nginx_entrypoint.get_domain_server_config(i, domain, certs_path, tenant_name, "access_log off;")


def test_get_domains_server_configs(tmpdir, tenant_nginx_entrypoint):
    tenant_name = "tenant1"
    certs_path = os.path.join(tmpdir, "certs")
    domains = [
        {
            "NAME": "test1.example.com",
            "CERT": "cert1",
            "KEY": "key1",
        },
        {
            "NAME": "test2.example.com",
            "CERT": "cert2",
            "KEY": "key2",
        },
    ]
    server_configs = tenant_nginx_entrypoint.get_domains_server_configs(domains, certs_path, tenant_name, "access_log off;")
    assert_domain_server_config(0, certs_path, "cert1", "key1")
    assert_domain_server_config(1, certs_path, "cert2", "key2")
    assert server_configs == [
        tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.JSON_ESCAPED_LOG_FORMAT, {"__TENANT_NAME__": tenant_name, "__POP_ID__": "unknown"}),
        expected_domain_server_config(tenant_nginx_entrypoint, 0, certs_path, "test1.example.com", tenant_name),
        expected_domain_server_config(tenant_nginx_entrypoint, 1, certs_path, "test2.example.com", tenant_name),
    ]


@pytest.mark.parametrize("url,expected_host,expected_scheme", [
    ("http://example.com/path", "example.com", "http"),
    ("https://secure.example.com/anotherpath", "secure.example.com", "https"),
    ("https://example.com", "example.com", "https"),
    ("invalid://example.com", None, None),
    ("ftp://example.com", None, None),
    ("example.com/path", None, None),
    ("", None, None),
    ("http", None, None),
    ("http:", None, None),
    ("http:/", None, None),
    ("http://", None, None),
    ("https://", None, None),
])
def test_get_url_host_scheme(tenant_nginx_entrypoint, url, expected_host, expected_scheme):
    if expected_host is None or expected_scheme is None:
        with pytest.raises(Exception, match=f'invalid URL: {url}'):
            tenant_nginx_entrypoint.get_url_host_scheme(url)
    else:
        host, scheme = tenant_nginx_entrypoint.get_url_host_scheme(url)
        assert host == expected_host
        assert scheme == expected_scheme


@pytest.mark.parametrize("trusted", [False, True])
def test_forward_one_address_to_both_origin_schemes(tmpdir, tenant_nginx_entrypoint, trusted):
    conf = tenant_nginx_entrypoint.get_default_conf(tmpdir, {
        **TEST_TENANT, **TEST_DOMAIN0, **TEST_ORIGIN0,
        "CWM_CDN_TRUSTED_CLIENT_IP_ENABLED": str(trusted),
        "CWM_CDN_TRUSTED_PROXY_CIDRS": "192.0.2.1/32",
    })
    front, origin = conf.split("listen 80 default_server;")
    assert "set_real_ip_from 127.0.0.1/32;" not in front
    assert front.count("set_real_ip_from 192.0.2.1/32;") == (2 if trusted else 0)
    assert "set_real_ip_from 127.0.0.1/32;" in origin
    assert "real_ip_recursive off;" in origin
    assert "$proxy_add_x_forwarded_for" not in conf
    for header in ("X-Real-IP", "X-Forwarded-For"):
        assert front.count(f"proxy_set_header {header} $remote_addr;") == 2
        assert origin.count(f"proxy_set_header {header} $origin_client_ip;") == 2
    assert conf.count('proxy_set_header Forwarded "";') == 4


def test_get_origin_server_config(tenant_nginx_entrypoint):
    tenant_name = "tenant1"
    with pytest.raises(AssertionError, match="URL must be set in the origin configuration"):
        tenant_nginx_entrypoint.get_origin_server_config([{}], tenant_name)
    origin = {
        "URL": "http://origin.example.com",
    }
    server_config = tenant_nginx_entrypoint.get_origin_server_config([origin], tenant_name)
    lua_origins = tenant_nginx_entrypoint.origins_to_lua([
        tenant_nginx_entrypoint.normalize_origin(origin, 0, 1)
    ])
    assert server_config == tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.ORIGINS_CONF_TEMPLATE, {
        "__TENANT_NAME__": tenant_name,
        "__ORIGINS_LUA__": lua_origins, "__EDGE_SECONDS__": "3600", "__RESPECT_ORIGIN__": "true",
        "__PROXY_NEXT_UPSTREAM_TRIES__": "1",
        "__NGINX_RESOLVER_CONFIG__": "",
        "__LOCATION_NGINX_CONFIG__": "",
        "__SERVER_NGINX_CONFIG__": "",
    })
    origin = {
        "URL": "https://secure-origin.example.com/path",
        "FOO": "bar",
    }
    with pytest.raises(AssertionError, match="Unknown origin configuration keys: FOO"):
        tenant_nginx_entrypoint.get_origin_server_config([origin], tenant_name)


def test_get_origin_server_config_multiple_origins(tenant_nginx_entrypoint):
    origins = [
        {
            "URL": "http://origin-a.example.com:8080",
            "NAME": "origin-a",
            "WEIGHT": "2",
            "HEALTHCHECK_PATH": "/healthz",
            "HEALTHCHECK_EXPECTEDSTATUS": "204",
            "HEALTHCHECK_INTERVAL": "5s",
            "HEALTHCHECK_TIMEOUT": "500ms",
            "HEALTHCHECK_HEALTHYTHRESHOLD": "1",
            "HEALTHCHECK_UNHEALTHYTHRESHOLD": "2",
        },
        {
            "URL": "https://origin-b.example.com",
            "NAME": "origin-b",
            "WEIGHT": "1",
            "HEALTHCHECK_ENABLED": "false",
        },
    ]
    server_config = tenant_nginx_entrypoint.get_origin_server_config(origins, "tenant1")
    assert "lua_shared_dict origin_health" in server_config
    assert "balancer_by_lua_block" in server_config
    assert "server 0.0.0.1 max_fails=1 fail_timeout=10s;" in server_config
    assert "proxy_next_upstream error timeout http_500 http_502 http_503 http_504;" in server_config
    assert 'name="origin-a"' in server_config
    assert 'host="origin-a.example.com"' in server_config
    assert 'host_header="origin-a.example.com:8080"' in server_config
    assert 'weight=2' in server_config
    assert 'path="/healthz"' in server_config
    assert 'expected_status=204' in server_config
    assert 'timeout=0.5' in server_config
    assert 'name="origin-b"' in server_config
    assert 'enabled=false' in server_config


def test_get_origin_server_config_preserves_single_origin_path_prefix(tenant_nginx_entrypoint):
    server_config = tenant_nginx_entrypoint.get_origin_server_config([
        {"URL": "https://origin.example.com/base"},
    ], "tenant1")
    assert 'request_uri_prefix="/base"' in server_config
    assert "proxy_pass https://tenant_origin_upstream$origin_request_uri;" in server_config


def test_get_origin_server_config_rejects_path_prefixed_multi_origin(tenant_nginx_entrypoint):
    with pytest.raises(AssertionError, match="Path-prefixed origin URLs are not supported with multiple origins"):
        tenant_nginx_entrypoint.get_origin_server_config([
            {"URL": "https://origin-a.example.com/path"},
            {"URL": "https://origin-b.example.com"},
        ], "tenant1")


def test_normalize_origin_defaults(tenant_nginx_entrypoint):
    origin = tenant_nginx_entrypoint.normalize_origin({"URL": "https://origin.example.com"}, 3, 1)
    assert origin["name"] == "origin-3"
    assert origin["weight"] == 1
    assert origin["health"] == {
        "enabled": True,
        "path": "/",
        "expected_status": 200,
        "interval": 10,
        "timeout": 2,
        "healthy_threshold": 2,
        "unhealthy_threshold": 3,
    }


def assert_test_default_conf(tenant_nginx_entrypoint, default_conf, certs_path, access_log_config='access_log off;', nginx_resolver_config=''):
    assert_domain_server_config(0, certs_path, TEST_DOMAIN0["D0_CERT"], TEST_DOMAIN0["D0_KEY"])
    lua_origins = tenant_nginx_entrypoint.origins_to_lua([
        tenant_nginx_entrypoint.normalize_origin({"URL": TEST_ORIGIN0["O0_URL"]}, 0, 1)
    ])
    assert default_conf == "\n".join([
        tenant_nginx_entrypoint.LUA_SSL_CONFIG,
        tenant_nginx_entrypoint.HTTP_HASH_CONFIG,
        tenant_nginx_entrypoint.cache_router_upstream(),
        tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.JSON_ESCAPED_LOG_FORMAT, {"__TENANT_NAME__": TEST_TENANT_NAME, "__POP_ID__": "unknown"}),
        expected_domain_server_config(tenant_nginx_entrypoint, 0, certs_path, TEST_DOMAIN0["D0_NAME"], TEST_TENANT_NAME, access_log_config),
        tenant_nginx_entrypoint.replace_keys(tenant_nginx_entrypoint.ORIGINS_CONF_TEMPLATE, {
            "__TENANT_NAME__": TEST_TENANT_NAME,
            "__ORIGINS_LUA__": lua_origins, "__EDGE_SECONDS__": "3600", "__RESPECT_ORIGIN__": "true",
            "__PROXY_NEXT_UPSTREAM_TRIES__": "1",
            "__NGINX_RESOLVER_CONFIG__": nginx_resolver_config,
            "__LOCATION_NGINX_CONFIG__": "",
            "__SERVER_NGINX_CONFIG__": "",
        }),
        tenant_nginx_entrypoint.get_metrics_server_config(),
    ])


def test_get_default_conf(tenant_nginx_entrypoint, tmpdir):
    certs_path = os.path.join(tmpdir, "certs")
    tenant_name = "tenant1"
    env = {
        "TENANT_NAME": tenant_name,
        "WORKER_PROCESSES": "2",
        "PATH": "/usr/sbin:/bin",
        "NGINX_RESOLVER_CONFIG": "resolver 127.0.0.53 valid=30s;",
    }
    with pytest.raises(Exception, match="At least one domain configuration is required"):
        tenant_nginx_entrypoint.get_default_conf(certs_path, env)
    env.update(TEST_DOMAIN0)
    with pytest.raises(Exception, match="At least one origin configuration is required"):
        tenant_nginx_entrypoint.get_default_conf(certs_path, env)
    env.update({
        **TEST_ORIGIN0,
        "O1_URL": "http://another-origin.example.com/path-prefix",
    })
    with pytest.raises(Exception, match="Path-prefixed origin URLs are not supported with multiple origins"):
        tenant_nginx_entrypoint.get_default_conf(certs_path, env)
    env["O1_URL"] = "http://another-origin.example.com"
    tenant_nginx_entrypoint.get_default_conf(certs_path, env)
    env.pop("O1_URL")
    default_conf = tenant_nginx_entrypoint.get_default_conf(certs_path, env)
    assert_test_default_conf(tenant_nginx_entrypoint, default_conf, certs_path, nginx_resolver_config=env["NGINX_RESOLVER_CONFIG"])
    assert "lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;" in default_conf
    assert "lua_ssl_verify_depth 5;" in default_conf
    assert "server_names_hash_bucket_size 128;" in default_conf
    assert "server_names_hash_max_size 4096;" in default_conf


def test_cache_env_support_and_disabled_bypass(tenant_nginx_entrypoint, tmpdir):
    certs_path = os.path.join(tmpdir, "certs")
    default_conf = tenant_nginx_entrypoint.get_default_conf(certs_path, {
        **TEST_TENANT,
        **TEST_DOMAIN0,
        **TEST_ORIGIN0,
        "CACHE_ENABLED": "false",
        "CACHE_STATUS_HEADER": "X-CWM-Cache-Status",
    })
    assert "proxy_pass http://127.0.0.1:80;" in default_conf
    assert "cwm_cache_router" not in default_conf
    assert 'more_set_headers "X-CWM-Cache-Status: BYPASS";' in default_conf
    assert "proxy_set_header X-CWMCDN-Cache-Enabled false;" in default_conf


def test_shared_router_pool(tenant_nginx_entrypoint, tmpdir, monkeypatch):
    monkeypatch.setattr(tenant_nginx_entrypoint, "CDN_CACHE_ROUTER", "https://router.test:8443")
    conf = tenant_nginx_entrypoint.get_default_conf(tmpdir, {
        **TEST_TENANT, **TEST_DOMAIN0, **TEST_ORIGIN0,
        "D1_NAME": "other.test", "D1_CERT": "cert2", "D1_KEY": "key2",
    })
    assert conf.count("upstream cwm_cache_router {") == 1
    assert "server router.test:8443;" in conf
    assert "cwm_cache_router router.test:8443;" in conf
    assert "default $proxy_host;" in conf
    assert "keepalive " in conf
    for directive in ('proxy_set_header Connection "";', 'proxy_http_version 1.1;',
                      'proxy_ssl_name router.test;', 'proxy_pass https://cwm_cache_router;',
                      'proxy_set_header Host $cwm_router_host;'):
        assert conf.count(directive) == 4


@pytest.mark.parametrize("invalid", ["ftp://router", "http://router:0", "http://router:99999",
                                     "http://x@router", "http://router/a;return"])
def test_invalid_router_url(tenant_nginx_entrypoint, monkeypatch, invalid):
    monkeypatch.setattr(tenant_nginx_entrypoint, "CDN_CACHE_ROUTER", invalid)
    with pytest.raises(ValueError):
        tenant_nginx_entrypoint.cache_router_upstream()


def test_cache_env_headers_overwrite_client_control(tenant_nginx_entrypoint, tmpdir):
    certs_path = os.path.join(tmpdir, "certs")
    default_conf = tenant_nginx_entrypoint.get_default_conf(certs_path, {
        **TEST_TENANT,
        **TEST_DOMAIN0,
        **TEST_ORIGIN0,
        "CACHE_EDGE_TTL_SECONDS": "300",
        "CACHE_RESPECT_ORIGIN_CACHE_CONTROL": "false",
        "CACHE_STATUS_HEADER": "X-CWM-Cache-Status",
    })
    assert "proxy_set_header X-CWMCDN-Tenant-Name tenant1;" in default_conf
    assert "proxy_set_header X-CWMCDN-Cache-Edge-TTL-Seconds 300;" in default_conf
    assert "proxy_set_header X-CWMCDN-Cache-Respect-Origin-Cache-Control false;" in default_conf
    assert "proxy_set_header X-CWMCDN-Cache-Status-Header X-CWM-Cache-Status;" in default_conf
    assert "add_header X-CWM-Cache-Status" not in default_conf
    assert 'more_set_headers "X-CWM-Cache-Status: BYPASS";' in default_conf
    assert "bypass_cookie" not in default_conf
    assert 'proxy_set_header X-CWMCDN-Cache-Cookie-Policy "";' not in default_conf


@pytest.mark.parametrize("cache", [{"bypassOnCookie": True}, {"bypassCookieNamePrefixes": ["wordpress_logged_in_"]}])
@pytest.mark.parametrize("respect", ["true", "false"])
def test_cookie_policy_bypasses_router_on_http_and_https(tenant_nginx_entrypoint, tmpdir, cache, respect):
    conf = tenant_nginx_entrypoint.get_default_conf(tmpdir, {
        **TEST_TENANT, **TEST_DOMAIN0, **TEST_ORIGIN0,
        "TENANT_POLICY_JSON": json.dumps({"cache": cache}),
        "CACHE_RESPECT_ORIGIN_CACHE_CONTROL": respect,
        "CACHE_STATUS_HEADER": "X-Cache-Status",
    })
    assert conf.count("policy.bypass_cookie(cache, ngx.var.http_cookie)") == 2
    assert "or ngx.var.http_cookie" not in conf
    assert conf.count("if ($cwmcdn_authorized)") == (0 if respect == "true" else 2)
    assert conf.count("if ($cwmcdn_bypass_cache)") == 2
    assert conf.count('more_set_headers "X-Cache-Status: BYPASS";') == 2
    assert "add_header X-Cache-Status" not in conf


def test_cache_status_header_can_be_disabled(tenant_nginx_entrypoint, tmpdir):
    certs_path = os.path.join(tmpdir, "certs")
    default_conf = tenant_nginx_entrypoint.get_default_conf(certs_path, {
        **TEST_TENANT,
        **TEST_DOMAIN0,
        **TEST_ORIGIN0,
        "CACHE_STATUS_HEADER": "",
    })
    assert "proxy_set_header X-CWMCDN-Cache-Status-Header \"\";" in default_conf
    assert "add_header X-CWM-Cache-Status" not in default_conf


def test_structured_access_log_schema_is_additive(tenant_nginx_entrypoint, tmpdir):
    certs_path = os.path.join(tmpdir, "certs")
    default_conf = tenant_nginx_entrypoint.get_default_conf(certs_path, {
        **TEST_TENANT,
        **TEST_DOMAIN0,
        **TEST_ORIGIN0,
        "POP_ID": "pop-a",
    })
    for field in [
        '"schema_version":"cdn_access_log_v1"',
        '"pop_id":"pop-a"',
        '"cdn_layer":"front"',
        '"accounting_source":true',
        '"bytes_sent":$body_bytes_sent',
        '"bytes_sent_including_headers":$bytes_sent',
        '"body_bytes_sent":$body_bytes_sent',
        '"cache_status":"$cdn_cache_status"',
        '"request_path":"$uri"',
        '"request":"$request"',
    ]:
        assert field in default_conf


def test_policy_renderer_safe_generated_config_and_policy_runtime(tenant_nginx_entrypoint, tmpdir):
    certs_path = os.path.join(tmpdir, "certs")
    policy = {
        "security": {
            "ipAccess": {"allowCidrs": ["10.0.0.0/8"], "blockCidrs": ["192.0.2.0/24"]},
            "request": {"maxBodySize": "1m"},
            "methods": {"block": ["DELETE"]},
            "urls": {"block": [{"name": "admin", "match": {"type": "glob", "path": "/admin/*"}}]},
            "rateLimit": {"enabled": True, "requests": 10, "period": "1m", "burst": 5, "key": "clientIp", "action": "captcha"},
        },
        "captcha": {
            "enabled": True,
            "provider": "turnstile",
            "siteKey": "site",
            "secretRef": {"name": "turnstile", "key": "secret"},
            "rules": [{"name": "protected", "match": {"type": "glob", "path": "/protected/*"}}],
        },
        "redirects": [{
            "name": "old",
            "when": {"path": {"type": "glob", "value": "/old/*"}},
            "to": "/new/",
            "status": 302,
            "preserveQuery": True,
        }, {
            "name": "missing",
            "when": {"path": {"type": "glob", "value": "/missing/*"}, "upstreamStatus": [404]},
            "to": "/new-missing/",
            "status": 302,
        }],
    }
    default_conf = tenant_nginx_entrypoint.get_default_conf(certs_path, {
        **TEST_TENANT,
        **TEST_DOMAIN0,
        **TEST_ORIGIN0,
        "TENANT_POLICY_JSON": json.dumps(policy),
        "CWM_CDN_TRUSTED_CLIENT_IP_ENABLED": "true",
        "CWM_CDN_TRUSTED_PROXY_CIDRS": "192.0.2.1/32",
        "CAPTCHA_SECRET_PATH": "/etc/cwm-cdn/captcha-secret/secret",
        "CAPTCHA_SIGNING_KEY_PATH": "/etc/cwm-cdn/signing-key/signing-key",
    })
    assert "client_max_body_size 1m;" in default_conf
    assert '"proxy_source_ip":"$realip_remote_addr"' in default_conf
    assert "listen 443 ssl proxy_protocol;" in default_conf
    assert default_conf.count("set_real_ip_from 192.0.2.1/32;") == 2
    assert "geo $realip_remote_addr $cwm_trusted_edge" in default_conf
    assert default_conf.count("if ($cwm_trusted_edge = 0) { return 403; }") == 2
    assert "if ($remote_addr != $proxy_protocol_addr) { return 403; }" in default_conf
    assert "if ($remote_addr != $http_x_forwarded_for) { return 403; }" in default_conf
    assert "real_ip_header proxy_protocol;" in default_conf
    assert "real_ip_header X-Forwarded-For;" in default_conf
    assert "deny 192.0.2.0/24;" in default_conf
    assert "allow 10.0.0.0/8;" in default_conf
    assert "deny all;" in default_conf
    assert "if ($request_method = DELETE) { return 403; }" in default_conf
    assert "if ($uri ~ ^/admin/.*$) { return 403; }" in default_conf
    assert "location ^~ /__cwmcdn/captcha/" in default_conf
    assert "cwm_policy.enforce_access" in default_conf
    assert "cwm_policy.handle_captcha" in default_conf
    assert 'signing_key_path = "/etc/cwm-cdn/signing-key/signing-key"' in default_conf
    assert 'os.getenv("CAPTCHA_SIGNING_KEY_PATH")' not in default_conf
    assert "if ($uri ~ ^/old/.*$) { return 302 /new/$is_args$args; }" in default_conf
    assert "header_filter_by_lua_block" in default_conf
    assert "cwm_policy.apply_response_redirect" in default_conf
    http_server = default_conf.split("listen 80;", 1)[1]
    assert "client_max_body_size 1m;" in http_server
    assert "if ($request_method = DELETE) { return 403; }" in http_server
    assert "if ($uri ~ ^/admin/.*$) { return 403; }" in http_server


def test_policy_renderer_hardens_redirect_targets(tenant_nginx_entrypoint):
    with pytest.raises(AssertionError, match="Invalid policy glob path"):
        tenant_nginx_entrypoint.get_policy_configs({
            "security": {"urls": {"block": [{"match": {"type": "glob", "path": "/x; return 200"}}]}},
        })
    with pytest.raises(AssertionError, match="Invalid redirect target"):
        tenant_nginx_entrypoint.get_policy_configs({
            "redirects": [{"when": {"path": {"type": "glob", "value": "/x"}}, "to": "/y; return 200"}],
        })
    _, location_config, _ = tenant_nginx_entrypoint.get_policy_configs({
        "security": {"rateLimit": {"enabled": True, "requests": 1, "period": "1m", "key": "clientIp", "action": "block"}},
        "redirects": [{"when": {"path": {"type": "glob", "value": "/x"}, "upstreamStatus": [404]}, "to": "/y"}],
    }, {"CWM_CDN_TRUSTED_CLIENT_IP_ENABLED": "true"})
    assert "cwm_policy.enforce_access" in location_config
    assert "cwm_policy.apply_response_redirect" in location_config


def test_captcha_runtime_template_uses_lua_handler(tenant_nginx_entrypoint):
    _, _, extra_locations = tenant_nginx_entrypoint.get_policy_configs(
        {"captcha": {"enabled": True, "provider": "turnstile", "siteKey": "site"}},
        {"CAPTCHA_SECRET_PATH": "/secret", "CAPTCHA_SIGNING_KEY_PATH": "/signing-key"},
    )
    assert "cwm_policy.handle_captcha" in extra_locations
    assert "captcha runtime is not enabled" not in extra_locations


def test_policy_renderer_preserve_query_with_existing_query(tenant_nginx_entrypoint):
    _, location_config, _ = tenant_nginx_entrypoint.get_policy_configs({
        "redirects": [{"when": {"path": {"type": "glob", "value": "/old/*"}}, "to": "/new/?fixed=1", "preserveQuery": True}],
    })
    assert "return 302 /new/?fixed=1&$args;" in location_config


def test_policy_renderer_treats_null_optional_lists_as_empty(tenant_nginx_entrypoint):
    server_config, location_config, extra_locations = tenant_nginx_entrypoint.get_policy_configs({
        "security": {
            "ipAccess": {"allowCidrs": None, "blockCidrs": None},
            "methods": {"block": None},
            "urls": {"block": None},
        },
        "captcha": {"rules": None},
        "redirects": None,
    })
    assert (server_config, location_config, extra_locations) == ("", "", "")


def test_policy_renderer_rejects_non_list_optional_lists(tenant_nginx_entrypoint):
    with pytest.raises(AssertionError, match="Invalid redirects: expected list"):
        tenant_nginx_entrypoint.get_policy_configs({"redirects": {}})


@pytest.mark.parametrize("cidrs", ["", "192.0.2.1/32,invalid"])
def test_trusted_listener_requires_valid_cidrs(tenant_nginx_entrypoint, tmp_path, cidrs):
    env = {**TEST_TENANT, **TEST_DOMAIN0, **TEST_ORIGIN0,
           "CWM_CDN_TRUSTED_CLIENT_IP_ENABLED": "true", "CWM_CDN_TRUSTED_PROXY_CIDRS": cidrs}
    with pytest.raises(AssertionError, match="CIDR"):
        tenant_nginx_entrypoint.get_default_conf(tmp_path, env)


def test_policy_renderer_rejects_raw_config(tenant_nginx_entrypoint):
    with pytest.raises(AssertionError, match="Raw config field is not allowed"):
        tenant_nginx_entrypoint.get_policy_configs({"security": {"nginxConfig": "return 200;"}})


@pytest.mark.parametrize("extraenv,assertkwargs", [
    ({},{}),
    ({
        "ENABLE_TENANT_ACCESS_LOGS": "true",
    }, {
        "access_log_config": 'access_log /var/log/nginx/access.logjson json_escaped;'
    }),
    ({
        "ENABLE_PLATFORM_LOGS": "true",
    }, {
        "access_log_config": 'access_log /var/log/nginx/access.logjson json_escaped;'
    })
])
def test_main(tenant_nginx_entrypoint, tmpdir, extraenv, assertkwargs):
    nginx_path = os.path.join(tmpdir, 'nginx')
    os.makedirs(os.path.join(nginx_path, 'conf.d'), exist_ok=True)
    certs_path = os.path.join(tmpdir, 'certs')
    nginx_resolver_config = "resolver 127.0.0.53 valid=30s;"
    tenant_nginx_entrypoint.main(nginx_path, certs_path, {**TEST_TENANT, **TEST_DOMAIN0, **TEST_ORIGIN0, "NGINX_RESOLVER_CONFIG": nginx_resolver_config, **extraenv})
    with open(os.path.join(nginx_path, "conf.d/default.conf")) as f:
        default_conf = f.read()
    assert_test_default_conf(tenant_nginx_entrypoint, default_conf, certs_path, nginx_resolver_config=nginx_resolver_config, **assertkwargs)


def assert_tenant_https(hostname, expected_body, method="GET"):
    cert = Path(__file__).with_name(f"{hostname}.crt").read_text()
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    with HTTPSConnectionPool(
        os.getenv("E2E_DOCKER_HOST_ADDR", "127.0.0.1"),
        port=58443,
        server_hostname=hostname,
        cert_reqs=ssl.CERT_NONE,  # The self-signed test certificate is verified by fingerprint.
        assert_fingerprint=fingerprint,
        timeout=10,
        retries=False,
    ) as pool:
        response = pool.request(method, "/", headers={"Host": hostname})
        assert response.status == 200
        assert response.data.decode().strip() == expected_body


@pytest.mark.skipif(os.getenv("E2E") != "yes", reason="Set E2E=yes to run E2E tests")
@pytest.mark.parametrize("testconf", [
    {},
    {
        "access_logs": True
    },
    {
        "access_logs": True,
        "elasticsearch": True,
    },
])
def test_e2e(testconf):
    try:
        dynamic_env = {}
        if testconf.get("access_logs"):
            dynamic_env["ENABLE_TENANT_ACCESS_LOGS"] = "true"
            if testconf.get("elasticsearch"):
                dynamic_env["ENABLE_ES_SINK"] = "true"
                dynamic_env["ES_ENDPOINTS"] = "[\\\"http://elasticsearch:9200\\\"]"
        with open(os.path.join(os.path.dirname(__file__), "test_tenant_nginx_dynamic.env"), "w") as f:
            for k, v in dynamic_env.items():
                f.write(f'{k}="{v}"\n')
            f.write("\n")
        cmd = [
            "docker", "compose", "-f", "test_tenant_nginx_compose.yaml",
            "up", "--wait", "--yes", "--build", "--force-recreate", "--remove-orphans", "tenant-nginx",
        ]
        if testconf.get("elasticsearch"):
            cmd.append("elasticsearch")
        subprocess.check_call(cmd, cwd=os.path.join(os.path.dirname(__file__)))
        time.sleep(5)
        assert_tenant_https("test1.example.com", "cache-router")
        assert_tenant_https("test2.aaa.bbb", "cache-router")
        assert_tenant_https("test1.example.com", "origin", "POST")
        assert_tenant_https("test2.aaa.bbb", "origin", "DELETE")
        docker_host_addr = os.getenv("E2E_DOCKER_HOST_ADDR", "localhost")
        assert subprocess.getstatusoutput(f"curl -s http://{docker_host_addr}:58080") == (0, "origin")
        assert subprocess.getstatusoutput(f"curl -s http://{docker_host_addr}:58080 -X POST") == (0, "origin")
        if testconf.get("access_logs"):
            got_it = False
            for i in range(60):
                time.sleep(1)
                if testconf.get("elasticsearch"):
                    out = None
                    try:
                        out = subprocess.check_output([
                            "docker", "compose", "-f", "test_tenant_nginx_compose.yaml", "exec", "elasticsearch", "curl", "localhost:9200/_search?index=vector-*",
                        ], text=True, cwd=os.path.join(os.path.dirname(__file__)))
                        res = json.loads(out)
                    except:
                        print(out)
                        res = None
                    if res:
                        try:
                            hits = res["hits"]["hits"]
                        except:
                            hits = []
                        if len(hits) >= 4:
                            lines = [hit["_source"] for hit in hits]
                            got_it = True
                            break
                else:
                    lines = subprocess.check_output([
                        "docker", "compose", "-f", "test_tenant_nginx_compose.yaml", "logs", "--tail=4", "--no-log-prefix", "tenant-nginx"
                    ], text=True, cwd=os.path.join(os.path.dirname(__file__)))
                    got_it = True
                    for line in lines.splitlines():
                        if not line.startswith("{"):
                            got_it = False
                    if got_it:
                        lines = [json.loads(line) for line in lines.splitlines()]
                        break
            assert got_it
            assert [line["request"] for line in lines] == [
                "GET / HTTP/1.1",
                "GET / HTTP/1.1",
                "POST / HTTP/1.1",
                "DELETE / HTTP/1.1",
            ]
    except:
        subprocess.call([
            "docker", "compose", "-f", "test_tenant_nginx_compose.yaml", "logs"
        ], cwd=os.path.join(os.path.dirname(__file__)))
        raise
    finally:
        subprocess.call([
            "docker", "compose", "-f", "test_tenant_nginx_compose.yaml", "down", "-v"
        ], cwd=os.path.join(os.path.dirname(__file__)))


@pytest.mark.parametrize("threshold", [1, 10, 11, 2147483647])
def test_health_probe_owner_and_limits(tenant_nginx_entrypoint, threshold):
    config = {"URL": "https://origin.test", "HEALTHCHECK_HEALTHYTHRESHOLD": threshold,
              "HEALTHCHECK_UNHEALTHYTHRESHOLD": threshold}
    conf = tenant_nginx_entrypoint.get_origin_server_config([config], "test")
    assert f"healthy_threshold={threshold},unhealthy_threshold={threshold}" in conf
    assert conf.index("if ngx.worker.id() ~= 0 then return end") < conf.index("ngx.timer.at(0, check_origin")
    for name in ("HEALTHCHECK_HEALTHYTHRESHOLD", "HEALTHCHECK_UNHEALTHYTHRESHOLD"):
        for invalid in (0, -1, 2147483648, "2.5"):
            with pytest.raises(AssertionError):
                tenant_nginx_entrypoint.get_origin_server_config([{**config, name: invalid}], "test")


def test_cache_policy_key_and_bypass(tenant_nginx_entrypoint):
    renderer = tenant_nginx_entrypoint

    def key(env, cache=None):
        config = renderer.get_cache_config(env, {"cache": cache or {}})
        routing = renderer.get_cache_routing_config(config, "demo")
        return routing.split("X-CWMCDN-Cache-Cookie-Policy ", 1)[1].split(";", 1)[0]

    assert key({}) == '""'
    rule = {"name": "login", "match": {"type": "glob", "path": "/login/*"}}
    assert len({key({}), key({"CACHE_EDGE_TTL_SECONDS": "300"}),
                key({"CACHE_RESPECT_ORIGIN_CACHE_CONTROL": "false"}),
                key({}, {"bypassPaths": [rule]})}) == 4
    with pytest.raises(AssertionError, match="between 300"):
        key({"CACHE_EDGE_TTL_SECONDS": "299"})


@pytest.mark.parametrize("name", ["X-CWMCDN-Internal-Cache", "X-Accel-Expires"])
def test_internal_headers_cannot_be_public_status(tenant_nginx_entrypoint, name):
    with pytest.raises(AssertionError, match="Unsafe"):
        tenant_nginx_entrypoint.get_cache_config({"CACHE_STATUS_HEADER": name})


def test_metrics_scopes_and_strips_internal_outcome(tenant_nginx_entrypoint, tmpdir):
    conf = tenant_nginx_entrypoint.get_default_conf(tmpdir, {
        **TEST_TENANT, **TEST_DOMAIN0, **TEST_ORIGIN0,
        "CACHE_STATUS_HEADER": "", "ENABLE_PLATFORM_LOGS": "true",
        "D0_REDIRECT_HTTP_TO_HTTPS": "true",
    })
    assert conf.count("set $cdn_layer front;") == 2
    assert conf.count("set $cdn_layer origin;") == 1
    assert conf.count("access_log /var/log/nginx/access.logjson json_escaped;") == 2
    assert 'local labels = {"layer", "status", "cache_status"}' in conf
    assert "proxy_hide_header X-CWMCDN-Internal-Cache;" in conf
    assert '"front:127.0.0.1:80" BYPASS;' in conf
    assert "cdn_bytes:inc(tonumber(ngx.var.body_bytes_sent), labels)" in conf
