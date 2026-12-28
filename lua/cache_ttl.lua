-- Compute the shared cache lifetime at the origin-facing tenant proxy, before
-- the shard sees response headers. Never rewrite browser caching directives.
local M = {}

function M.seconds(edge, respect, response, now, parse_time)
    if response.status >= 500 or response.status == 206 or response.content_range
        or response.set_cookie or response.range or response.truncated
        or (response.content_type or ""):lower():find("^text/event%-stream")
        or (not respect and (response.authorization or response.cookie)) then
        return 0
    end

    local control = response.control or ""
    if type(control) == "table" then control = table.concat(control, ",") end
    -- Fail closed on quoted extensions (including commas inside quotes) and
    -- conflicting freshness directives. Never override private or no-store.
    if control:find('"', 1, true) then return 0 end
    local ages = {}
    for directive in control:lower():gmatch("[^,]+") do
        local name = directive:match("^%s*([^=%s]+)")
        if name == "private" or name == "no-store" or (respect and name == "no-cache") then
            return 0
        end
        if respect and (name == "s-maxage" or name == "max-age") then
            local seconds = tonumber(directive:match("=%s*(%d+)%s*$"))
            if not seconds or ages[name] then return 0 end
            ages[name] = seconds
        end
    end
    if not respect then return edge end

    local ttl = ages["s-maxage"] or ages["max-age"]
    if not ttl and response.expires then
        if type(response.expires) ~= "string" then return 0 end
        local expiry = parse_time(response.expires)
        if not expiry then return 0 end
        ttl = expiry - now
    end
    if response.age then
        if type(response.age) ~= "string" or not response.age:match("^%d+$") then return 0 end
        ttl = (ttl or edge) - tonumber(response.age)
    end
    return math.max(0, math.min(edge, ttl or edge))
end

return M
