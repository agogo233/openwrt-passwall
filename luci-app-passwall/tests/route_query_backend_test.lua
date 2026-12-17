local here = (arg[0]:match("^(.*)[/\\]") or ".") .. "/../luasrc/passwall/"
package.path = here .. "?.lua;" .. package.path
local M = require "route_query_engine"

local pass, fail = 0, 0
local function chk(n, g, w) if g == w then pass = pass + 1 else fail = fail + 1; print("FAIL "..n..": "..tostring(g).." != "..tostring(w)) end end

local function make_env(options)
  options = options or {}
  return {
    sys = {
      -- 注意:find 必须用 plain 模式,否则 "command -v" 中的 "-" 会被当作 Lua 模式魔法字符
      exec = function(c)
        if c:find("command -v fw4", 1, true) then return options.fw4 or "" end
        if c:find("dnsmasq -v", 1, true) then
          if c:find("nftset", 1, true) then return options.dns_nftset or "0" end
          if c:find("ipset", 1, true) then return options.dns_ipset or "0" end
        end
        if c:find("command -v iptables", 1, true) then return options.iptables or "" end
        if c:find("command -v ipset", 1, true) then return options.ipset_bin or "" end
        return ""
      end
    }
  }
end

local complete = make_env({
  fw4 = "/usr/sbin/fw4",
  dns_nftset = "1",
  dns_ipset = "1",
  iptables = "/usr/sbin/iptables",
  ipset_bin = "/usr/sbin/ipset",
})
chk("runtime nft", M.detect_backend({ use_tables = "nftables", sys = complete.sys }), "nft")
chk("runtime ipset", M.detect_backend({ use_tables = "iptables", sys = complete.sys }), "ipset")
chk("prefer nft", M.detect_backend({ prefer_nft = "1", sys = complete.sys }), "nft")
chk("prefer ipset", M.detect_backend({ prefer_nft = "0", sys = complete.sys }), "ipset")

local ipset_only = make_env({
  dns_ipset = "1",
  iptables = "/usr/sbin/iptables",
  ipset_bin = "/usr/sbin/ipset",
})
chk("prefer nft falls back ipset", M.detect_backend({ prefer_nft = "1", sys = ipset_only.sys }), "ipset")

local nft_only = make_env({
  fw4 = "/usr/sbin/fw4",
  dns_nftset = "1",
})
chk("prefer ipset falls back nft", M.detect_backend({ prefer_nft = "0", sys = nft_only.sys }), "nft")

print(string.format("backend-test: %d passed, %d failed", pass, fail))
if fail > 0 then os.exit(1) end
return { pass = pass, fail = fail }
