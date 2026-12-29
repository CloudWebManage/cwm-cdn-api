local cwm_policy = require "cwm_policy"

local function shared_dict()
    local values = {}
    return {
        incr = function(_, key, amount, init)
            if values[key] == nil then
                values[key] = init
            end
            values[key] = values[key] + amount
            return values[key]
        end,
    }
end

local function ngx_stub()
    return {
        var = { uri = "/", request_uri = "/", host = "tenant.example", remote_addr = "127.0.0.1" },
        HTTP_SERVICE_UNAVAILABLE = 503,
        HTTP_TOO_MANY_REQUESTS = 429,
        HTTP_MOVED_TEMPORARILY = 302,
        ERR = "ERR",
        time = function()
            return 1
        end,
        escape_uri = function(value)
            return value
        end,
        log = function() end,
        say = function() end,
        redirect = function() end,
    }
end

local function userdata_value()
    local value = true
    return debug.upvalueid(function()
        return value
    end, 1)
end

describe("cwm_policy", function()
    it("bypasses cookies only when configured", function()
        assert.is_false(cwm_policy.bypass_cookie({}, "sid=1"))
        assert.is_false(cwm_policy.bypass_cookie({bypassOnCookie=true}, nil))
        assert.is_true(cwm_policy.bypass_cookie({bypassOnCookie=true}, "sid=1"))
    end)

    it("matches literal, case-sensitive prefixes on cookie names only", function()
        local policy = {bypassCookieNamePrefixes={"wp.", "wordpress_logged_in_"}}
        assert.is_true(cwm_policy.bypass_cookie(policy, "theme=light;  wordpress_logged_in_hash=abc"))
        assert.is_true(cwm_policy.bypass_cookie(policy, "wp.session =;theme=1"))
        assert.is_false(cwm_policy.bypass_cookie(policy, "id=wordpress_logged_in_abc=1; wpx=1"))
        assert.is_false(cwm_policy.bypass_cookie(policy, "WP.id=1; other_wp.id=1"))
    end)

    it("matches safe path globs", function()
        assert.is_true(cwm_policy.glob_match("/protected/*", "/protected/a/b"))
        assert.is_true(cwm_policy.glob_match("/exact", "/exact"))
        assert.is_false(cwm_policy.glob_match("/protected/*", "/public/a"))
    end)

    it("detects captcha-protected paths", function()
        local policy = {
            captcha = {
                enabled = true,
                rules = {
                    { name = "protected", match = { type = "glob", path = "/protected/*" } },
                },
            },
        }

        assert.is_true(cwm_policy.path_requires_captcha(policy, "/protected/index.html"))
        assert.is_false(cwm_policy.path_requires_captcha(policy, "/public/index.html"))
    end)

    it("enforces fixed-window rate limits with burst", function()
        local dict = shared_dict()
        local rate_limit = { enabled = true, requests = 2, period = "1m", burst = 1 }

        assert.is_false(cwm_policy.rate_limit_exceeded(rate_limit, dict, 10, "client", "tenant"))
        assert.is_false(cwm_policy.rate_limit_exceeded(rate_limit, dict, 20, "client", "tenant"))
        assert.is_false(cwm_policy.rate_limit_exceeded(rate_limit, dict, 30, "client", "tenant"))
        assert.is_true(cwm_policy.rate_limit_exceeded(rate_limit, dict, 40, "client", "tenant"))
        assert.is_false(cwm_policy.rate_limit_exceeded(rate_limit, dict, 70, "client", "tenant"))
    end)

    it("selects response-status redirects by path and upstream status", function()
        local policy = {
            redirects = {
                {
                    name = "missing",
                    when = { path = { type = "glob", value = "/old/*" }, upstreamStatus = { 404 } },
                    to = "/new/",
                    status = 302,
                },
            },
        }

        assert.are.same(policy.redirects[1], cwm_policy.redirect_for_response(policy, "/old/page", 404, "502, 404"))
        assert.is_nil(cwm_policy.redirect_for_response(policy, "/old/page", 404, "200"))
        assert.is_nil(cwm_policy.redirect_for_response(policy, "/other/page", 404, "404"))
    end)

    it("selects response-status redirects without a path matcher", function()
        local policy = {
            redirects = {
                {
                    name = "not-found",
                    when = { upstreamStatus = { 404 } },
                    to = "/404.html",
                    status = 302,
                },
            },
        }

        assert.are.same(policy.redirects[1], cwm_policy.redirect_for_response(policy, "/anything", 404, "404"))
    end)

    it("treats JSON null optional policy objects as absent", function()
        local policy = { security = userdata_value(), captcha = userdata_value(), redirects = userdata_value() }

        assert.is_false(cwm_policy.path_requires_captcha(policy, "/"))
        assert.is_nil(cwm_policy.redirect_for_response(policy, "/", 404, "404"))
        assert.is_true(cwm_policy.enforce_access(policy, { ngx = ngx_stub() }))
    end)

    it("treats JSON null rateLimit as disabled", function()
        local policy = { security = { rateLimit = userdata_value() } }

        assert.is_true(cwm_policy.enforce_access(policy, { ngx = ngx_stub() }))
    end)
end)

describe("compression guard", function()
    local function encoding(accept, headers, vars, err)
        local stub = ngx_stub()
        stub.var = vars or {}
        stub.var.cwmcdn_compression = stub.var.cwmcdn_compression or "auto"
        stub.var.http_accept_encoding = accept
        stub.var.request_method = stub.var.request_method or "GET"
        stub.resp = {get_headers = function() return headers or {}, err end}
        stub.req = {
            clear_header = function(name) if name == "Accept-Encoding" then accept = nil end end,
            set_header = function(name, value) if name == "Accept-Encoding" then accept = value end end,
        }
        cwm_policy.guard_compression(stub)
        return accept
    end

    it("allows anonymous HTML and selects the preferred supported coding", function()
        assert.equal("br", encoding("gzip, br", {}, {sent_http_content_type = "text/html; charset=utf-8"}))
        assert.equal("gzip", encoding("br;q=0.2, gzip;q=0.8"))
        assert.equal("br", encoding("GZip;q=0, Br; q=1.0"))
        assert.equal("gzip", encoding("br;q=0, *;q=0.5"))
        assert.is_nil(encoding("br;q=0, gzip;q=0"))
        assert.is_nil(encoding("identity"))
        assert.is_nil(encoding("gzip;q=0.5,identity;q=1"))
        assert.is_nil(encoding("br;q=bad"))
        assert.is_nil(encoding("br;q=01"))
        assert.is_nil(encoding("br;q=1.001, gzip;q=0.0001"))
        assert.equal("gzip", encoding("gzip,br;q=0,br"))
        assert.is_nil(encoding(nil))
    end)

    it("enforces domain preferences without enabling unsupported encodings", function()
        assert.equal("gzip", encoding("gzip, br", {}, {cwmcdn_compression = "gzip"}))
        assert.is_nil(encoding("gzip", {}, {cwmcdn_compression = "br"}))
        assert.is_nil(encoding("gzip, br", {}, {cwmcdn_compression = "off"}))
    end)

    it("suppresses both encodings on sensitive, partial or non-transformable responses", function()
        for _, headers in ipairs({
            {["cache-control"] = {"public", "No-Transform"}},
            {["cache-control"] = "Private"}, {["cache-control"] = "no-store"},
            {["set-cookie"] = "session=test"}, {["content-range"] = "bytes 0-10/15"},
        }) do
            assert.is_nil(encoding("br, gzip", headers))
        end
        for _, vars in ipairs({
            {http_cache_control = "no-transform"}, {http_authorization = ""},
            {http_cookie = "0"}, {http_range = "bytes=0-10"}, {request_method = "POST"},
        }) do
            assert.is_nil(encoding("br, gzip", {}, vars))
        end
        assert.is_nil(encoding("br, gzip", {}, {}, "truncated"))
    end)
end)
