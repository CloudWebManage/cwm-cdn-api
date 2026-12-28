local ttl = require "cache_ttl"

describe("cache TTL", function()
    local function seconds(fields, respect)
        fields.status = fields.status or 200
        return ttl.seconds(300, respect ~= false, fields, 1000, tonumber)
    end

    it("prefers s-maxage over max-age over Expires and caps freshness", function()
        assert.equal(300, seconds({}))
        assert.equal(300, seconds({control = "max-age=600"}))
        assert.equal(37, seconds({control = {"max-age=99", "S-MAXAGE=40"}, age = "3", expires = "1001"}))
        assert.equal(99, seconds({control = "max-age=99", expires = "1001"}))
        assert.equal(1, seconds({expires = "1001"}))
        assert.equal(0, seconds({expires = "999"}))
        assert.equal(0, seconds({control = "max-age=0"}))
        assert.equal(0, seconds({control = "no-cache"}))
    end)

    it("overrides freshness only on safe responses", function()
        assert.equal(300, seconds({control = "no-cache, max-age=0", expires = "999"}, false))
        assert.equal(0, seconds({authorization = "0"}, false))
        assert.equal(0, seconds({cookie = ""}, false))
        for _, fields in ipairs({
            {control = {"public", "Private"}}, {control = "PUBLIC, no-store"},
            {control = 'ext="a, public, b"'}, {set_cookie = "session=x"},
            {status = 206}, {status = 503}, {range = "bytes=0-2"}, {content_range = "bytes 0-2/10"},
            {content_type = "text/event-stream; charset=utf-8"}, {truncated = true},
        }) do
            assert.equal(0, seconds(fields))
            assert.equal(0, seconds(fields, false))
        end
    end)
end)
