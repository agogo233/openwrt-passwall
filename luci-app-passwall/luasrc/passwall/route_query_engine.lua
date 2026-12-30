local M = {}

local function value_or(value, default)
  if value == nil or value == "" then return default end
  return value
end

local function forwarding_value(value, default)
  if value == nil or value == "" or value == "default" then return default end
  return value
end

local function enabled(value)
  if value == nil or value == "" then return true end
  return value == "1" or value == true
end

function M.build_config(global_cfg, forwarding_cfg)
  global_cfg = global_cfg or {}
  forwarding_cfg = forwarding_cfg or {}
  local cfg = {
    use_block_list = value_or(global_cfg.use_block_list, "1"),
    use_direct_list = value_or(global_cfg.use_direct_list, "1"),
    use_proxy_list = value_or(global_cfg.use_proxy_list, "1"),
    use_gfw_list = value_or(global_cfg.use_gfw_list, "1"),
    chn_list = value_or(global_cfg.chn_list, "direct"),
    tcp_proxy_mode = value_or(global_cfg.tcp_proxy_mode, "proxy"),
    udp_proxy_mode = value_or(global_cfg.udp_proxy_mode, "proxy"),
    use_fakedns = value_or(global_cfg.remote_fakedns, "0"),
    tcp_redir_ports = forwarding_value(forwarding_cfg.tcp_redir_ports, "80,443"),
    udp_redir_ports = forwarding_value(forwarding_cfg.udp_redir_ports, "1:65535"),
    tcp_no_redir_ports = forwarding_value(forwarding_cfg.tcp_no_redir_ports, "disable"),
    udp_no_redir_ports = forwarding_value(forwarding_cfg.udp_no_redir_ports, "disable"),
    tcp_proxy_drop_ports = forwarding_value(forwarding_cfg.tcp_proxy_drop_ports, "disable"),
    udp_proxy_drop_ports = forwarding_value(forwarding_cfg.udp_proxy_drop_ports, "80,443"),
    proxy_mode_preset = global_cfg.proxy_mode_preset,
  }
  if cfg.tcp_proxy_mode ~= "disable" then cfg.tcp_proxy_mode = "proxy" end
  if cfg.udp_proxy_mode ~= "disable" then cfg.udp_proxy_mode = "proxy" end
  cfg.proxy_mode = cfg.tcp_proxy_mode
  return cfg
end

function M.is_ipv4(s)
  if type(s) ~= "string" then return false end
  if s:find(":") then return false end
  local parts = {}
  for p in string.gmatch(s, "[^.]+") do
    table.insert(parts, p)
  end
  if #parts ~= 4 then return false end
  for _, p in ipairs(parts) do
    if not string.match(p, "^%d+$") then return false end
    local v = tonumber(p)
    if not v or v < 0 or v > 255 then return false end
  end
  return true
end

function M.is_ipv6(s)
  return type(s) == "string" and s:find(":") ~= nil
end

function M.family(s)
  if M.is_ipv6(s) then return "ipv6" end
  if M.is_ipv4(s) then return "ipv4" end
  return ""
end

local function ipv4_number(s)
  if not M.is_ipv4(s) then return nil end
  local value = 0
  for part in string.gmatch(s, "[^.]+") do
    value = value * 256 + tonumber(part)
  end
  return value
end

local function ipv6_groups(s)
  s = string.lower(tostring(s)):gsub("%%.*$", "")
  local function parse(text)
    local result = {}
    for group in string.gmatch(text, "[^:]+") do
      local value = tonumber(group, 16)
      if not value then return nil end
      result[#result + 1] = value
    end
    return result
  end
  local occurrences
  _, occurrences = s:gsub("::", "")
  if occurrences == 1 then
    local left, right = s:match("^(.-)::(.*)$")
    local left_groups = parse(left)
    local right_groups = parse(right)
    if not left_groups or not right_groups then return nil end
    local zeros = 8 - #left_groups - #right_groups
    if zeros < 1 then return nil end
    local groups = {}
    for _, value in ipairs(left_groups) do groups[#groups + 1] = value end
    for _ = 1, zeros do groups[#groups + 1] = 0 end
    for _, value in ipairs(right_groups) do groups[#groups + 1] = value end
    return groups
  end
  if occurrences > 1 then return nil end
  local groups = parse(s)
  if not groups or #groups ~= 8 then return nil end
  return groups
end

function M.ip_in_cidr(ip, cidr)
  if type(ip) ~= "string" or type(cidr) ~= "string" then return false end
  local addr, prefix = cidr:match("^(.-)/(%d+)$")
  if not addr then
    addr = cidr
    prefix = nil
  end
  if ip:find(":") then
    local ip_groups = ipv6_groups(ip)
    local net_groups = ipv6_groups(addr)
    if not ip_groups or not net_groups then return false end
    local bits = tonumber(prefix or 128)
    if bits < 0 or bits > 128 then return false end
    for i = 1, 8 do
      local remaining = bits - (i - 1) * 16
      if remaining <= 0 then break end
      if remaining >= 16 then
        if ip_groups[i] ~= net_groups[i] then return false end
      else
        local divisor = 2 ^ (16 - remaining)
        if math.floor(ip_groups[i] / divisor) ~= math.floor(net_groups[i] / divisor) then return false end
      end
    end
    return true
  end
  local ip_value = ipv4_number(ip)
  local net_value = ipv4_number(addr)
  if not ip_value or not net_value then return false end
  local bits = tonumber(prefix or 32)
  if bits < 0 or bits > 32 then return false end
  local divisor = 2 ^ (32 - bits)
  return math.floor(ip_value / divisor) == math.floor(net_value / divisor)
end

function M.port_in(range, port)
  if not port then return true end
  local p = tonumber(port)
  if not p then return false end
  if not range or range == "" or range == "default" then return true end
  if range == "1:65535" or range == "1-65535" then return true end
  for tok in string.gmatch(range, "[^,]+") do
    tok = string.gsub(tok, "%s", "")
    local lo, hi = string.match(tok, "^(%d+)[%:%-](%d+)$")
    if lo then
      if p >= tonumber(lo) and p <= tonumber(hi) then return true end
    elseif string.match(tok, "^%d+$") then
      if p == tonumber(tok) then return true end
    end
  end
  return false
end

function M.shell_quote(value)
  return "'" .. tostring(value):gsub("'", "'\\''") .. "'"
end

function M.make_hit(backend, env)
  local probe = env._probe
  if not probe then
    probe = function(cmd)
      return env.sys.call(cmd .. " >/dev/null 2>&1")
    end
  end
  return function(set_base, target)
    local is6 = M.family(target) == "ipv6"
    local vname = is6 and set_base .. "6" or set_base
    local sv = is6 and set_base .. "6_static" or set_base .. "_static"
    local qname = M.shell_quote(vname)
    local qstatic = M.shell_quote(sv)
    local qtarget = M.shell_quote(target)
    if backend == "nft" then
      if probe("nft get element inet passwall " .. qname .. " { " .. qtarget .. " }") == 0 then return true end
      if probe("nft get element inet passwall " .. qstatic .. " { " .. qtarget .. " }") == 0 then return true end
    else
      if probe("ipset -q test " .. qname .. " " .. qtarget) == 0 then return true end
      if probe("ipset -q test " .. qstatic .. " " .. qtarget) == 0 then return true end
    end
    return false
  end
end

local function protocol_config(cfg, proto)
  if proto == "udp" then
    return {
      redir = cfg.udp_redir_ports or "1:65535",
      drop = cfg.udp_proxy_drop_ports or "disable",
      mode = cfg.udp_proxy_mode or cfg.proxy_mode or "proxy",
    }
  end
  return {
    redir = cfg.tcp_redir_ports or "80,443",
    drop = cfg.tcp_proxy_drop_ports or "disable",
    mode = cfg.tcp_proxy_mode or cfg.proxy_mode or "proxy",
  }
end

local function drop_hit(cfg, proto, port)
  if not port or port == "" then return false end
  local drop = protocol_config(cfg, proto).drop
  return drop ~= "" and drop ~= "disable" and drop ~= "default" and M.port_in(drop, port)
end

local function redir_hit(cfg, proto, port)
  if not port or port == "" then return true end
  return M.port_in(protocol_config(cfg, proto).redir, port)
end

local function proxy_candidate(matched, note_key, cfg, proto, port)
  if drop_hit(cfg, proto, port) then
    return { decision = "block", matched = matched, note_key = "proxy_drop" }
  end
  if not redir_hit(cfg, proto, port) then return nil end
  return { decision = "proxy", matched = matched, note_key = note_key }
end

local function direct_candidate(matched, note_key, cfg, proto, port)
  if not redir_hit(cfg, proto, port) then return nil end
  return { decision = "direct", matched = matched, note_key = note_key }
end

local function default_result(cfg, proto, port)
  local mode = protocol_config(cfg, proto).mode
  if mode == "disable" then
    return { decision = "direct", matched = "default", note_key = "default_direct" }
  end
  if drop_hit(cfg, proto, port) then
    return { decision = "block", matched = "default", note_key = "proxy_drop" }
  end
  if not port or port == "" or redir_hit(cfg, proto, port) then
    return { decision = "proxy", matched = "default", note_key = "default_proxy" }
  end
  return { decision = "direct", matched = "default", note_key = "default_direct" }
end

function M.decide_ip(backend, hit, target, port, proto, cfg)
  cfg = cfg or {}
  local hitf = function(base)
    return hit(base, target)
  end
  if hitf("psw_lan") then
    return { decision = "direct", matched = "psw_lan", note_key = "lan" }
  end
  if hitf("psw_vps") then
    return { decision = "direct", matched = "psw_vps", note_key = "vps" }
  end
  local noredir
  if proto == "udp" then
    noredir = cfg.udp_no_redir_ports
  else
    noredir = cfg.tcp_no_redir_ports
  end
  noredir = noredir or "disable"
  if noredir ~= "disable" and noredir ~= "default"
       and port and port ~= "" and M.port_in(noredir, port) then
    return { decision = "direct", matched = "no_redir", note_key = "no_redir" }
  end
  if enabled(cfg.use_block_list) and hitf("psw_block") then
    return { decision = "block", matched = "psw_block", note_key = "block" }
  end
  if enabled(cfg.use_direct_list) and hitf("psw_white") then
    return { decision = "direct", matched = "psw_white", note_key = "white" }
  end
  local fake_cidr
  if M.ip_in_cidr(target, "198.18.0.0/16") then
    fake_cidr = "198.18.0.0/16"
  elseif M.ip_in_cidr(target, "2001:2::/48") then
    fake_cidr = "2001:2::/48"
  end
  if (cfg.use_fakedns == "1" or cfg.use_fakedns == true) and fake_cidr then
    if drop_hit(cfg, proto, port) then
      return { decision = "block", matched = fake_cidr, note_key = "proxy_drop" }
    end
    return { decision = "proxy", matched = fake_cidr, note_key = "fakedns" }
  end
  if enabled(cfg.use_proxy_list) and hitf("psw_black") then
    local result = proxy_candidate("psw_black", "black", cfg, proto, port)
    if result then return result end
  end
  if enabled(cfg.use_gfw_list) and hitf("psw_gfw") then
    local result = proxy_candidate("psw_gfw", "gfw", cfg, proto, port)
    if result then return result end
  end
  local chn = cfg.chn_list or "direct"
  if chn ~= "0" and hitf("psw_chn") then
    local result
    if chn == "proxy" then
      result = proxy_candidate("psw_chn", "chn_proxy", cfg, proto, port)
    else
      result = direct_candidate("psw_chn", "chn_direct", cfg, proto, port)
    end
    if result then return result end
  end
  if (cfg.use_shunt_node == "1" or cfg.use_shunt_node == true) and hitf("psw_shunt") then
    local result = proxy_candidate("psw_shunt", "shunt", cfg, proto, port)
    if result then return result end
  end
  return default_result(cfg, proto, port)
end

function M.set_decision(setname, cfg)
  cfg = cfg or {}
  local base = string.gsub(setname, "_static$", "")
  base = string.gsub(base, "%d+$", "")
  base = string.gsub(base, "^psw_", "")
  if base == "block" and enabled(cfg.use_block_list) then
    return { decision = "block", note_key = "block" }
  end
  if base == "white" and enabled(cfg.use_direct_list) then
    return { decision = "direct", note_key = "white" }
  end
  if base == "black" and enabled(cfg.use_proxy_list) then
    return { decision = "proxy", note_key = "black" }
  end
  if base == "gfw" and enabled(cfg.use_gfw_list) then
    return { decision = "proxy", note_key = "gfw" }
  end
  if base == "shunt" and (cfg.use_shunt_node == "1" or cfg.use_shunt_node == true) then
    return { decision = "proxy", note_key = "shunt" }
  end
  if base == "chn" and (cfg.chn_list or "direct") ~= "0" then
    if cfg.chn_list == "proxy" then
      return { decision = "proxy", note_key = "chn_proxy" }
    end
    return { decision = "direct", note_key = "chn_direct" }
  end
  return nil
end

function M.parse_mapping(raw)
  local list = {}
  if not raw then return list end
  for line in string.gmatch(raw, "([^\n]+)") do
    line = string.gsub(line, "\r", "")
    line = string.gsub(line, "^%s+", "")
    if line:find("=") then
      local dom = string.match(line, "=/%.%s*([^/]+)/")
      if not dom then dom = string.match(line, "=/%.%s*([^/]+)$") end
      if dom then
        dom = string.gsub(dom, "^%.+", "")
        local sets = {}
        for s in string.gmatch(line, "psw_%a[%a%d_]*") do
          table.insert(sets, s)
        end
        table.insert(list, { domain = dom, sets = sets })
      end
    end
  end
  return list
end

function M.domain_decision(domain, mappings, cfg, port, proto)
  cfg = cfg or {}
  local noredir
  if proto == "udp" then
    noredir = cfg.udp_no_redir_ports
  else
    noredir = cfg.tcp_no_redir_ports
  end
  noredir = noredir or "disable"
  if noredir ~= "disable" and noredir ~= "default"
       and port and port ~= "" and M.port_in(noredir, port) then
    return { decision = "direct", matched = "no_redir", note_key = "no_redir", source = "mapping" }
  end
  for _, e in ipairs(mappings) do
    if domain == e.domain
        or string.sub(domain, -(string.len(e.domain) + 1)) == "." .. e.domain then
      for _, setname in ipairs(e.sets) do
        local d = M.set_decision(setname, cfg)
        if d then
          local result = d
          if d.decision == "proxy" then
            result = proxy_candidate(setname, d.note_key, cfg, proto, port)
          elseif d.note_key == "chn_direct" then
            result = direct_candidate(setname, d.note_key, cfg, proto, port)
          end
          if result then
            return { decision = result.decision, matched = setname, note_key = result.note_key, source = "mapping" }
          end
        end
      end
    end
  end
  return nil
end

function M.note_msgid(k)
  local map = {
    lan = "LAN local direct",
    vps = "VPS node direct",
    no_redir = "No-proxy port, direct",
    fakedns = "FakeDNS range, goes proxy",
    block = "Block list hit",
    white = "Direct list hit",
    black = "Proxy list hit",
    gfw = "GFW list hit",
    chn_proxy = "China list hit (proxy mode)",
    chn_direct = "China list hit (direct mode)",
    shunt = "Shunt node hit",
    proxy_drop = "Proxy drop port hit",
    default_proxy = "Default port goes proxy",
    default_direct = "Not matched any list, goes direct",
    no_rule = "No domain rule matched, judged by resolved IP",
    resolve_fail = "Domain resolution failed",
    client_cfg_notfound = "Proxy client running config (global.json) not found",
    client_predicted = "Estimated from configured route (reference only)",
    client_fallback = "No rule matched, uses fallback exit",
    client_uncertain = "Proxy client rule match is uncertain",
    acl_no_match = "No ACL matched; global config applies",
    acl_no_proxy_mode = "Device is in the no-proxy ACL mode",
    acl_socks_node = "Socks node has no client-side routing rules",
    acl_single_node = "Single node; all traffic goes through this node",
  }
  return map[k] or k
end

-- ACL 分区可覆盖的选项按 app.sh/nftables.sh 的合并语义分两类:
-- 路由列表/模式:ACL 自身值 → 硬编码默认值(build_config 缺省),不回退全局值
-- 端口:ACL 自身值 → 全局 forwarding 值 → 默认值
M.ACL_ROUTE_KEYS = {
	"use_direct_list", "use_proxy_list", "use_block_list", "use_gfw_list",
	"chn_list", "tcp_proxy_mode", "udp_proxy_mode"
}
M.ACL_PORT_KEYS = {
	"tcp_no_redir_ports", "udp_no_redir_ports", "tcp_redir_ports",
	"udp_redir_ports", "tcp_proxy_drop_ports", "udp_proxy_drop_ports"
}

-- 源地址匹配:sources 支持精确 IP/MAC、IPv4 CIDR 与 IP 段(iprange)形式;
-- ipset:xxx 形式依赖运行时集合内容,无法静态解析,不参与匹配
local function source_match(src, item)
	item = tostring(item)
	if item == "" then return false end
	if string.lower(item) == string.lower(src) then return true end
	if M.is_ipv4(src) then
		if item:find("/", 1, true) then
			return M.ip_in_cidr(src, item)
		end
		local lo, hi = item:match("^(%d+%.%d+%.%d+%.%d+)%s*-%s*(%d+%.%d+%.%d+%.%d+)$")
		if lo and hi then
			local v = ipv4_number(src)
			local a, b = ipv4_number(lo), ipv4_number(hi)
			return v ~= nil and a ~= nil and b ~= nil and v >= a and v <= b
		end
	end
	return false
end

function M.find_acl(src, acl_sections)
	if src == nil or type(acl_sections) ~= "table" then return nil end
	src = tostring(src)
	src = string.gsub(src, "^%s+", "")
	src = string.gsub(src, "%s+$", "")
	if src == "" then return nil end
	for _, acl in ipairs(acl_sections) do
		if type(acl.sources) == "table" then
			for _, item in ipairs(acl.sources) do
				if source_match(src, item) then
					return acl
				end
			end
		end
	end
	return nil
end

function M.acl_overrides(acl_sec)
	local ov = { route = {}, ports = {} }
	if type(acl_sec) ~= "table" then return ov end
	if acl_sec.mode == "0" then
		ov.ports.tcp_no_redir_ports = "1:65535"
		ov.ports.udp_no_redir_ports = "1:65535"
	end
	for _, k in ipairs(M.ACL_ROUTE_KEYS) do
		local v = acl_sec[k]
		if v ~= nil and v ~= "" then ov.route[k] = v end
	end
	for _, k in ipairs(M.ACL_PORT_KEYS) do
		local v = acl_sec[k]
		if v ~= nil and v ~= "" and v ~= "default" then ov.ports[k] = v end
	end
	return ov
end

function M.detect_backend(env)
  env = env or {}
  local use_tables = env.use_tables and tostring(env.use_tables):gsub("%s+", "") or ""
  if use_tables == "nftables" then return "nft" end
  if use_tables == "iptables" then return "ipset" end
  local exec = function(s) return env.sys.exec(s) end
  local function command(s)
    local value = exec(s)
    if not value then return "" end
    return tostring(value):gsub("%s+", "")
  end
  local fw4 = command("command -v fw4 2>/dev/null")
  local dns_nft = command("dnsmasq -v 2>/dev/null | grep -qw nftset && echo 1 || echo 0") == "1"
  local dns_ipset = command("dnsmasq -v 2>/dev/null | grep -qw ipset && echo 1 || echo 0") == "1"
  local has_ipt = command("command -v iptables-legacy 2>/dev/null || command -v iptables 2>/dev/null") ~= ""
  local has_ipset = command("command -v ipset 2>/dev/null") ~= ""
  local nft_ready = fw4 ~= "" and dns_nft
  local ipset_ready = has_ipt and has_ipset and dns_ipset
  local prefer_nft = env.prefer_nft or "1"
  if prefer_nft == "0" then
    if ipset_ready then return "ipset" end
    if nft_ready then return "nft" end
    return "ipset"
  end
  if nft_ready then return "nft" end
  if ipset_ready then return "ipset" end
  return "nft"
end

function M.read_global_json(env)
  local path = env.global_path
  if not path then
    path = string.format("/tmp/etc/%s/acl/default/global.json", env.appname or "passwall")
  end
  return env.readfile(path)
end

local function list_has(list, value)
  if type(list) ~= "table" then return false end
  for _, item in ipairs(list) do
    if tostring(item) == tostring(value) then return true end
  end
  return false
end

local function has_unhandled_condition(rule)
  local fields = {
    "domain_suffix", "domain_keyword", "domain_regex", "rule_set",
    "ip_is_private", "source_ip_is_private", "source_ip_cidr", "inbound",
    "network", "protocol", "port", "port_range", "process_name", "invert",
  }
  for _, field in ipairs(fields) do
    if rule[field] ~= nil then return true end
  end
  if type(rule.domain) == "table" then
    for _, domain in ipairs(rule.domain) do
      if type(domain) == "string" and domain:find("geosite") then return true end
    end
  end
  if rule.outbound and type(rule.domain) ~= "table" and type(rule.ip_cidr) ~= "table" then
    return true
  end
  return false
end

function M.is_quic_logical_reject(rule)
  if type(rule) ~= "table" or rule.action ~= "reject" then return false end
  if rule.type ~= "logical" or rule.mode ~= "and" then return false end
  if type(rule.rules) ~= "table" or #rule.rules ~= 2 then return false end
  local traffic = rule.rules[1]
  local domain = rule.rules[2]
  if type(domain) ~= "table" then return false end
  if type(traffic) ~= "table" or traffic.type ~= "logical" or traffic.mode ~= "or" then return false end
  if type(traffic.rules) ~= "table" then return false end
  local quic = false
  for _, condition in ipairs(traffic.rules) do
    if type(condition) == "table" then
      if list_has(condition.network, "udp") and list_has(condition.port, 443) then
        quic = true
      end
      if list_has(condition.protocol, "quic") then
        quic = true
      end
    end
  end
  if not quic then return false end
  return domain.invert == true and list_has(domain.domain_regex, ".+")
end

function M.client_decide(env, target, opts)
  opts = opts or {}
  local tr = env.tr or function(s) return s end
  local c = {
    available = false, core = "", rules_count = 0, rule = nil, outbound = nil,
    final = false, uncertain = false, note_key = "client_cfg_notfound", note = "",
  }
  local raw = M.read_global_json(env)
  if not raw or raw == "" then
    c.note = tr(M.note_msgid(c.note_key))
    return c
  end
  if not env.jsonc_parse then
    c.note = tr(M.note_msgid(c.note_key))
    return c
  end
  local json = env.jsonc_parse(raw)
  if type(json) ~= "table" then
    c.note = tr(M.note_msgid(c.note_key))
    return c
  end
  if json.route and json.route.rules then
    c.core = "sing-box"
  elseif json.routing and json.routing.rules then
    c.core = "xray"
  end
  local rules
  if c.core == "sing-box" then
    rules = json.route and json.route.rules
  else
    rules = json.routing and json.routing.rules
  end
  if type(rules) ~= "table" then rules = {} end
  c.rules_count = #rules

  local default_out, final_out
  if c.core == "sing-box" then
    default_out = json.route and json.route.default_outbound
    final_out = json.route and json.route.final
  else
    default_out = json.routing and json.routing.default_outbound
    final_out = json.routing and json.routing.final
  end
  local predicted = nil
  local matched_rule = nil
  local unknown_precondition = false
  local is_ip = M.family(target) ~= ""
  for _, r in ipairs(rules) do
    if type(r) == "table" then
      local is_quic_rule = M.is_quic_logical_reject(r)
      if is_quic_rule and opts.proto == "udp" and tostring(opts.port) == "443" and is_ip then
        if unknown_precondition then
          c.uncertain = true
        else
          predicted = "block"
        end
        matched_rule = r
        break
      end
      if not is_quic_rule then
        local both_conditions = type(r.domain) == "table" and type(r.ip_cidr) == "table"
        local unsupported_action = r.action and type(r.domain) ~= "table" and type(r.ip_cidr) ~= "table"
        if has_unhandled_condition(r) or both_conditions or unsupported_action then
          unknown_precondition = true
        else
          if type(r.domain) == "table" then
            for _, d in ipairs(r.domain) do
              if type(d) == "string" and not d:find("geosite") then
                local dom = string.gsub(d, "^%-?", "")
                dom = string.gsub(dom, "^%.", "")
                if target == dom or string.sub(target, -(string.len(dom) + 1)) == "." .. dom then
                  if r.action == "reject" then
                    predicted = "block"
                    matched_rule = r
                  elseif r.outbound and type(r.outbound) == "string" and string.len(r.outbound) > 0 then
                    predicted = r.outbound
                    matched_rule = r
                  end
                  break
                end
              end
            end
            if predicted then break end
          end
          if not predicted and is_ip and type(r.ip_cidr) == "table" then
            for _, cidr in ipairs(r.ip_cidr) do
              if type(cidr) == "string" and M.ip_in_cidr(target, cidr) then
                if r.action == "reject" then
                  predicted = "block"
                  matched_rule = r
                elseif r.outbound and type(r.outbound) == "string" and string.len(r.outbound) > 0 then
                  predicted = r.outbound
                  matched_rule = r
                end
                break
              end
            end
            if predicted then break end
          end
        end
      end
    end
  end
  if c.uncertain then
    c.outbound = "unknown"
    c.rule = matched_rule and (matched_rule["rule_no"] or matched_rule.id) or nil
    c.final = false
    c.note_key = "client_uncertain"
    c.note = tr(M.note_msgid(c.note_key)) .. " (unknown)"
    c.available = true
    return c
  end
  local out = predicted
  local fallback = false
  if not out then
    out = default_out
    if type(out) ~= "string" then out = final_out end
    fallback = true
  end
  c.outbound = out
  c.rule = matched_rule and (matched_rule["rule_no"] or matched_rule.id) or nil
  c.final = fallback
  c.note_key = fallback and "client_fallback" or "client_predicted"
  c.note = tr(M.note_msgid(c.note_key)) .. " (" .. tostring(out) .. ")"
  c.available = true
  return c
end

function M.query(opts, env)
  opts = opts or {}
  env = env or {}
  local tr = env.tr or function(s) return s end
  local target = opts.target or ""
  target = string.gsub(target, "^%s+", "")
  target = string.gsub(target, "%s+$", "")
  if target == "" then
    return { code = 0, message = tr("Please enter query content!") }
  end
  local port = opts.port or ""
  port = string.gsub(port, "^%s+", "")
  port = string.gsub(port, "%s+$", "")
  local proto = opts.proto or "tcp"

  local cfg = env.cfg or {}
  local family = M.family(target)
  local is_domain = family == ""

  local backend = env.backend
  if not backend then backend = M.detect_backend(env) end

  local resp = {
    code = 1, target = target,
    type = is_domain and "domain" or "ip",
    family = is_domain and "" or family,
    port = port == "" and nil or port,
    proto = proto,
  }
  local hit = M.make_hit(backend, env)
  local sys = { backend = backend }

  if is_domain then
    local mappings = M.parse_mapping(env.dns_mapping_raw or "")
    local dd = M.domain_decision(target, mappings, cfg, port, proto)
    if dd then
      sys.decision = dd.decision
      sys.matched = dd.matched
      sys.note = tr(M.note_msgid(dd.note_key))
    else
      local ips = nil
      if env.resolve_domain then ips = env.resolve_domain(target) end
      if ips and #ips > 0 then
        local resolved = {}
        local first = nil
        local amb = false
        for _, ip in ipairs(ips) do
          local r = M.decide_ip(backend, hit, ip, port, proto, cfg)
          table.insert(resolved, { ip = ip, decision = r.decision, matched = r.matched, note_key = r.note_key })
          if first == nil then
            first = r
          elseif first.decision ~= r.decision then
            amb = true
          end
        end
        sys.resolved = resolved
        sys.dns_note = tr("DNS")
        if first and not amb then
          sys.decision = first.decision
          sys.matched = first.matched
          sys.note = tr(M.note_msgid("no_rule"))
        else
          sys.decision = "unknown"
          sys.note = tr(M.note_msgid("no_rule"))
        end
      else
        sys.note = tr(M.note_msgid("resolve_fail"))
      end
    end
  else
    local r = M.decide_ip(backend, hit, target, port, proto, cfg)
    sys.decision = r.decision
    sys.matched = r.matched
    sys.note = tr(M.note_msgid(r.note_key))
  end

  resp.system = sys
  resp.client = M.client_decide(env, target, opts)
  return resp
end

return M
