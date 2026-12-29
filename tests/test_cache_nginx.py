import os
import time
import subprocess

import pytest


def test_replace_keys(cache_nginx_entrypoint):
    assert cache_nginx_entrypoint.replace_keys(
        "hello __NAME__, welcome to __PLACE__!",
        {
            "__NAME__": "Alice",
            "__PLACE__": "Wonderland",
        }
    ) == "hello Alice, welcome to Wonderland!"


def test_get_default_conf_router(cache_nginx_entrypoint):
    assert cache_nginx_entrypoint.get_default_conf({
        "TYPE": "router",
        "NGINX_UPSTREAM_CACHE_SERVERS": "cache1:80\ncache2:80\n",
    }) == cache_nginx_entrypoint.replace_keys(
        cache_nginx_entrypoint.DEFAULT_CONF_ROUTER_TEMPLATE,
        {
            "__NGINX_HTTP_CONFIGS__": "",
            "__NGINX_SERVER_CONFIGS__": "",
            "__NGINX_LOCATION_CONFIGS__": "",
            "__NGINX_UPSTREAM_CACHE_SERVERS__": "cache1:80\ncache2:80\n",
        }
    )


def test_router_keeps_consistent_hash_and_original_uri(cache_nginx_entrypoint):
    router = cache_nginx_entrypoint.get_router_default_conf({"NGINX_UPSTREAM_CACHE_SERVERS": "server shard:80;"})
    assert "hash $http_x_cwmcdn_tenant_name$request_uri consistent;" in router
    assert "server shard:80;" in router
    assert "proxy_pass http://cache$request_uri;" in router


def test_get_default_conf_cache(cache_nginx_entrypoint):
    assert cache_nginx_entrypoint.get_default_conf({
        "TYPE": "cache",
    }) == cache_nginx_entrypoint.replace_keys(
        cache_nginx_entrypoint.DEFAULT_CONF_CACHE_TEMPLATE,
        {
            "__NGINX_HTTP_CONFIGS__": "",
            "__NGINX_SERVER_CONFIGS__": "",
            "__NGINX_LOCATION_CONFIGS__": "",
            "__NGINX_RESOLVER_CONFIG__": cache_nginx_entrypoint.DEFAULT_NGINX_RESOLVER_CONFIG,
            "__TENANT_PROXY_PASS_DOMAIN__": cache_nginx_entrypoint.DEFAULT_TENANT_PROXY_PASS_DOMAIN,
            "__PURGE_RUNTIME_HTTP_CONFIG__": "",
            "__PURGE_RUNTIME_ADMIN_SERVER_CONFIG__": "",
            "__PURGE_RUNTIME_SERVER_CONFIG__": "",
            "__PURGE_RUNTIME_LOCATION_CONFIG__": "",
        }
    )


@pytest.mark.parametrize("purge", ["true", "false"])
def test_auth_and_status_do_not_depend_on_admin_server(cache_nginx_entrypoint, purge):
    conf = cache_nginx_entrypoint.get_default_conf({"TYPE": "cache", "ENABLE_PURGE_RUNTIME": purge})
    assert "proxy_cache_bypass $cwmcdn_authorized $cwmcdn_range;" in conf
    assert "proxy_set_header Range $http_range;" in conf
    assert "proxy_set_header If-Range $http_if_range;" in conf
    assert "proxy_no_cache $cwmcdn_range;" in conf
    assert "proxy_no_cache $cwmcdn_auth_no_store;" in conf
    assert conf.count("header_filter_by_lua_block") == 1
    assert 'set $cwmcdn_purge_token "|v2|$http_x_cwmcdn_cache_cookie_policy|";' in conf


def test_get_default_conf_cache_with_purge_runtime(cache_nginx_entrypoint):
    conf = cache_nginx_entrypoint.get_default_conf({
        "TYPE": "cache",
        "ENABLE_PURGE_RUNTIME": "true",
        "CWMCDN_CACHE_ADMIN_PORT": "8081",
        "CWMCDN_CACHE_ADMIN_TOKEN": "secret",
    })
    assert "lua_shared_dict cwmcdn_purge" in conf
    assert "listen       8081;" in conf
    assert "location = /internal/purge" in conf
    assert 'local token = "secret"' in conf
    assert "cache admin token is not configured" in conf
    assert "local function select_newer_token" in conf
    assert 'local everything = dict:get(tenant .. "|everything|")' in conf
    assert "dict:get_keys(0)" in conf
    assert 'ngx.var.cwmcdn_purge_token .. everything .. "|" .. token' in conf
    assert "X-CWMCDN-Purge-Token" not in conf
    assert "header_filter_by_lua_block" in conf
    assert "selectorsApplied" in conf


def test_main(tmpdir, cache_nginx_entrypoint):
    nginx_conf_path = tmpdir
    os.makedirs(os.path.join(nginx_conf_path, "conf.d"))
    cache_nginx_entrypoint.main(nginx_conf_path, {
        "TYPE": "cache",
    })
    with open(os.path.join(nginx_conf_path, "conf.d/default.conf")) as f:
        assert f.read() == cache_nginx_entrypoint.get_default_conf({
            "TYPE": "cache",
        })


def assert_curl_cache_server(tenant_name, expected_output, expected_cache_server):
    docker_host_addr = os.getenv("E2E_DOCKER_HOST_ADDR", "localhost")
    p = subprocess.Popen([
        "curl", "-v",
        "-H", f"X-CWMCDN-TENANT-NAME: {tenant_name}",
        f"http://{docker_host_addr}:48180"
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert p.wait() == 0
    assert p.stdout.read().decode().strip() == expected_output
    cache_server = None
    for line in p.stderr.read().decode().splitlines():
        if line.startswith('< X-CWMCDN-Cache-Server: '):
            cache_server = line.strip().split(':')[1].strip()
    assert cache_server == expected_cache_server


@pytest.mark.skipif(os.getenv("E2E") != "yes", reason="Set E2E=yes to run E2E tests")
def test_e2e():
    try:
        subprocess.check_call([
            "docker", "compose", "-f", "test_cache_nginx_compose.yaml",
            "up", "--wait", "--yes", "--build", "--force-recreate", "--remove-orphans",
        ], cwd=os.path.join(os.path.dirname(__file__)))
        time.sleep(5)
        assert_curl_cache_server("tenant1", "tenant1", "cache3")
        assert_curl_cache_server("tenant2", "tenant2", "cache3")
        assert_curl_cache_server("tenant3", "tenant3", "cache1")
        assert_curl_cache_server("tenant4", "tenant4", "cache2")
    finally:
        subprocess.call([
            "docker", "compose", "-f", "test_cache_nginx_compose.yaml", "down", "-v"
        ], cwd=os.path.join(os.path.dirname(__file__)))


@pytest.mark.parametrize("query,expected", [("nil", "/a"), ("io.stdout", "/a"), ('""', "/a"), ('"x=1"', "/a?x=1"), ("false", None), ("42", None), ("{}", None)])
def test_purge_query_runtime(cache_nginx_entrypoint, query, expected):
    """Execute the generated handler; io.stdout models CJSON's truthy null userdata."""
    import json
    import shutil
    lua = shutil.which("lua")
    if not lua:
        pytest.skip("Lua interpreter required")
    conf = cache_nginx_entrypoint.get_default_conf({"TYPE": "cache", "ENABLE_PURGE_RUNTIME": "true", "CWMCDN_CACHE_ADMIN_TOKEN": "secret"})
    handler = conf.split("content_by_lua_block {", 1)[1].split("\n        }", 1)[0]
    setup = r'''local payload = {tenant="test", selectors={{type="path", path="/a", query=QUERY}}}
local changes, opens = {}, 0
package.preload["cjson.safe"] = function() return {null=io.stdout, decode=function() return payload end, encode=function() return "{}" end} end
ngx = {req={read_body=function() end, get_body_data=function() return "{}" end}, var={http_authorization="Bearer secret"}, now=function() return 123 end, header={}, say=function() end, shared={cwmcdn_purge={safe_set=function(_,key) changes[#changes+1]=key; return true end}}}
io.open = function() opens=opens+1; return {write=function() return true end, flush=function() return true end, close=function() end} end
local function run()
'''.replace("QUERY", query)
    if expected is None:
        setup = setup.replace("local changes, opens", 'table.insert(payload.selectors, 1, {type="path", path="/valid"})\nlocal changes, opens')
        check = "assert(ngx.status == 400); assert(#changes == 0); assert(opens == 0)"
    else:
        check = 'assert(ngx.status == nil); assert(changes[1] == ' + json.dumps("test|path|" + expected) + ')'
    result = subprocess.run([lua, "-"], input=setup + handler + "\nend\nrun()\n" + check, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr


def test_full_purge_ignores_selector_clock_and_reports_failed_writes(cache_nginx_entrypoint, tmpdir):
    """Execute both handlers with a future exact token and a frozen wall clock."""
    import shutil

    lua = shutil.which("lua")
    if not lua:
        pytest.skip("Lua interpreter required")
    conf = cache_nginx_entrypoint.get_default_conf({
        "TYPE": "cache",
        "ENABLE_PURGE_RUNTIME": "true",
        "CWMCDN_CACHE_ADMIN_TOKEN": "test",
        "CWMCDN_PURGE_INDEX_PATH": os.path.join(tmpdir, "journal"),
    })
    admin = conf.split("content_by_lua_block {", 1)[1].split("\n        }", 1)[0]
    lookup = conf.split("access_by_lua_block {", 1)[1].split("\n        }", 1)[0]
    script = """
local values = {["site|path|/page"] = "999999", ["site|everything|"] = "123"}
local dict = {
  get = function(_, key) return values[key] end,
  get_keys = function() return {} end,
  safe_set = function(_, key, value) values[key] = value; return true end,
}
local payload = {tenant="site", scope="everything"}
package.preload["cjson.safe"] = function()
  return {decode=function() return payload end, encode=function(result) return result end}
end
local ack
ngx = {
  req={read_body=function() end, get_body_data=function() return "{}" end},
  var={http_authorization="Bearer test", http_x_cwmcdn_tenant_name="site", uri="/page"},
  now=function() return 123 end, header={}, say=function(result) ack = result end,
  shared={cwmcdn_purge=dict},
}
local function purge()
""" + admin + """
end
local function key()
  ngx.var.cwmcdn_purge_token = "|v2||"
""" + lookup + """
  return ngx.var.cwmcdn_purge_token
end
local old = key()
ngx.var.request_id = "first"
purge()
assert(ack.success and ack.selectorsApplied == 1)
local first = key()
assert(first ~= old)
ngx.var.request_id = "second"
purge()
assert(key() ~= first and key() ~= old)
dict.safe_set = function() return nil, "no memory" end
purge()
assert(ngx.status == 503 and ack.success == false)
"""
    result = subprocess.run([lua, "-"], input=script, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    with open(os.path.join(tmpdir, "journal")) as f:
        assert f.read().splitlines() == ["site\teverything\t\tfirst", "site\teverything\t\tsecond"]
