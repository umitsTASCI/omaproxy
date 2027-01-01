.pragma library

// Pure helpers shared by the bar widget, the profile editor and the tests.
// Nothing here touches QML items, processes or the filesystem.

var PROTOCOLS = ["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks", "http"]
var MODES = ["tun", "proxy", "local"]
var DNS_STRATEGIES = ["prefer_ipv4", "ipv4_only", "prefer_ipv6", "ipv6_only"]
var TRANSPORTS = ["tcp", "ws", "grpc", "http", "httpupgrade"]
var FLOWS = ["", "xtls-rprx-vision", "xtls-rprx-vision-udp443"]
var VMESS_SECURITY = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"]
var SS_METHODS = [
  "aes-128-gcm",
  "aes-192-gcm",
  "aes-256-gcm",
  "chacha20-ietf-poly1305",
  "xchacha20-ietf-poly1305",
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305"
]
var FINGERPRINTS = ["", "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"]

var GLYPHS = {
  disconnected: "\u{F099E}",
  proxy: "\u{F099D}",
  tun: "\u{F0565}",
  alert: "\u{F0ECC}"
}

var ID_RE = /^[A-Za-z0-9_-]{1,64}$/

var ERROR_KEYS = {
  invalid_link: "error.invalid_link",
  no_internet: "error.no_internet",
  tls_failed: "error.tls_failed",
  sub_failed: "error.sub_failed",
  no_links: "error.no_links",
  export_failed: "error.export_failed",
  not_connected: "error.not_connected",
  exit_ip_failed: "error.exit_ip_failed",
  clipboard_empty: "error.clipboard_empty",
  invalid_profile: "error.invalid_profile",
  invalid_input: "error.invalid_input",
  profile_missing: "error.profile_missing",
  chain_missing: "error.chain_missing",
  engine_missing: "error.engine_missing",
  tun_cap_missing: "error.tun_cap_missing",
  tun_conflict: "error.tun_conflict",
  port_in_use: "error.port_in_use",
  singbox_check_failed: "error.singbox_check_failed",
  start_failed: "error.start_failed",
  engine_exited: "error.engine_exited",
  write_failed: "error.write_failed",
  setup_failed: "error.setup_failed",
  backend_failed: "error.backend_failed",
  timeout: "error.timeout",
  test_failed: "error.test_failed",
  not_found: "error.not_found",
  internal_error: "error.internal_error"
}

function str(value, max) {
  if (typeof value !== "string") return ""
  return value.slice(0, max)
}

function cleanCode(value) {
  return str(value, 64).replace(/[^A-Za-z0-9_]/g, "")
}

function cleanId(value) {
  return str(value, 64).replace(/[^A-Za-z0-9_-]/g, "")
}

function protocolLabel(type) {
  switch (type) {
    case "vless": return "VLESS"
    case "vmess": return "VMess"
    case "trojan": return "Trojan"
    case "shadowsocks": return "Shadowsocks"
    case "hysteria2": return "Hysteria2"
    case "socks": return "SOCKS5"
    case "http": return "HTTP"
    default: return String(type || "").slice(0, 24)
  }
}

function formatHostPort(server, port) {
  var host = str(server, 253)
  if (host.indexOf(":") !== -1 && host.charAt(0) !== "[") host = "[" + host + "]"
  var p = Number(port)
  return host + ":" + (isFinite(p) && p > 0 ? Math.round(p) : "?")
}

function profileSubtitle(profile) {
  if (!profile || typeof profile !== "object") return ""
  return protocolLabel(profile.type) + " \u00B7 " + formatHostPort(profile.server, profile.server_port)
}

// Tooltip sinks outside our control get plain, bounded, markup-free text.
function sanitizeTooltip(value, maxLen) {
  var limit = maxLen === undefined ? 160 : maxLen
  var text = typeof value === "string" ? value : String(value === undefined || value === null ? "" : value)
  text = text.replace(/[\r\n\t]+/g, " ").replace(/[<>]/g, function (ch) { return ch === "<" ? "\u2039" : "\u203A" })
  text = text.replace(/[\u0000-\u001F\u007F]/g, "").replace(/\s+/g, " ").trim()
  return text.slice(0, limit)
}

function errorKey(code) {
  var clean = cleanCode(code)
  return ERROR_KEYS[clean] || (clean === "" ? "" : "error.generic")
}

function defaultSettings() {
  return {
    mode: "tun",
    port: 2080,
    active_profile: "",
    chain_profile: "",
    auto_connect: false,
    auto_reconnect: false,
    rotate_minutes: 0,
    auto_failover: false,
    dns_server: "1.1.1.1",
    dns_strategy: "prefer_ipv4",
    mtu: 9000,
    bypass_domains: [],
    bypass_ips: [],
    bypass_processes: [],
    block_domains: []
  }
}

function normalizeDomainList(value, maxItems) {
  var limit = maxItems === undefined ? 100 : maxItems
  var parts = []
  if (typeof value === "string") {
    if (value.length > 8192) return []
    parts = value.split(/[\s,;]+/)
  } else if (Array.isArray(value)) {
    for (var i = 0; i < value.length && i < 200; i++) {
      if (typeof value[i] === "string") parts.push(value[i])
    }
  } else {
    return []
  }
  var out = []
  var seen = {}
  for (var j = 0; j < parts.length && out.length < limit; j++) {
    var item = String(parts[j] || "").trim().toLowerCase()
    if (item.indexOf("*.") === 0) item = item.slice(2)
    item = item.replace(/^\.+|\.+$/g, "")
    if (!item || item.length > 253 || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(item) || item.indexOf("..") !== -1) continue
    if (!seen[item]) {
      seen[item] = true
      out.push(item)
    }
  }
  return out
}

function normalizeIpList(value, maxItems) {
  var limit = maxItems === undefined ? 100 : maxItems
  var parts = []
  if (typeof value === "string") {
    if (value.length > 8192) return []
    parts = value.split(/[\s,;]+/)
  } else if (Array.isArray(value)) {
    for (var i = 0; i < value.length && i < 200; i++) {
      if (typeof value[i] === "string") parts.push(value[i])
    }
  } else {
    return []
  }
  var out = []
  var seen = {}
  for (var j = 0; j < parts.length && out.length < limit; j++) {
    var item = String(parts[j] || "").trim()
    if (item === "" || item.length > 64) continue
    // IPv4/IPv6 address or CIDR. The backend canonicalises the prefix; the
    // model keeps the user's text as long as it is shaped like one.
    if (!/^[0-9a-fA-F:.]+(?:\/[0-9]{1,3})?$/.test(item)) continue
    if (item.indexOf(":") === -1 && !/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/.test(item)) continue
    if (!seen[item]) {
      seen[item] = true
      out.push(item)
    }
  }
  return out
}

function normalizeProcessList(value, maxItems) {
  var limit = maxItems === undefined ? 50 : maxItems
  var parts = []
  if (typeof value === "string") {
    if (value.length > 4096) return []
    parts = value.split(/[\s,;]+/)
  } else if (Array.isArray(value)) {
    for (var i = 0; i < value.length && i < 200; i++) {
      if (typeof value[i] === "string") parts.push(value[i].trim())
    }
  } else {
    return []
  }
  var out = []
  var seen = {}
  for (var j = 0; j < parts.length && out.length < limit; j++) {
    var item = String(parts[j] || "").trim()
    if (item === "" || item.length > 64 || !/^[A-Za-z0-9._+-]+$/.test(item)) continue
    if (!seen[item]) {
      seen[item] = true
      out.push(item)
    }
  }
  return out
}

function defaultRuntime() {
  return {
    running: false,
    mode: "",
    profile_id: "",
    chain_profile_id: "",
    port: 0,
    pid: 0,
    started_at: 0,
    error: "",
    error_detail: "",
    system_proxy_applied: false
  }
}

function defaultEngine() {
  return { installed: false, path: "", version: "", tun_capable: false, getcap: false, setcap: false }
}

function normalizeProfile(raw) {
  if (!raw || typeof raw !== "object") return null
  var id = str(raw.id, 64)
  if (!ID_RE.test(id)) return null
  var type = str(raw.type, 16).toLowerCase()
  if (PROTOCOLS.indexOf(type) === -1) return null
  var server = str(raw.server, 253)
  if (server === "") return null
  var port = Number(raw.server_port)
  if (!isFinite(port) || port < 1 || port > 65535) return null
  var name = str(raw.name, 80)
  if (name === "") name = formatHostPort(server, port)
  var tlsIn = raw.tls && typeof raw.tls === "object" ? raw.tls : {}
  var realityIn = tlsIn.reality && typeof tlsIn.reality === "object" ? tlsIn.reality : {}
  var trIn = raw.transport && typeof raw.transport === "object" ? raw.transport : {}
  var ttype = str(trIn.type, 16).toLowerCase()
  if (TRANSPORTS.indexOf(ttype) === -1) ttype = "tcp"
  var alpn = []
  if (Array.isArray(tlsIn.alpn)) {
    for (var i = 0; i < tlsIn.alpn.length && i < 4; i++) {
      var item = str(tlsIn.alpn[i], 32)
      if (item !== "") alpn.push(item)
    }
  }
  var flow = str(raw.flow, 64)
  if (FLOWS.indexOf(flow) === -1) flow = ""
  var security = str(raw.security, 32).toLowerCase()
  if (VMESS_SECURITY.indexOf(security) === -1) security = "auto"
  var method = str(raw.method, 64).toLowerCase()
  if (SS_METHODS.indexOf(method) === -1) method = ""
  var fingerprint = str(tlsIn.fingerprint, 24).toLowerCase()
  if (FINGERPRINTS.indexOf(fingerprint) === -1) fingerprint = ""
  var alterId = Number(raw.alter_id)
  if (!isFinite(alterId) || alterId < 0 || alterId > 65535) alterId = 0
  return {
    id: id,
    name: name,
    type: type,
    server: server,
    server_port: Math.round(port),
    uuid: str(raw.uuid, 128),
    username: str(raw.username, 128),
    password: str(raw.password, 512),
    method: method,
    security: security,
    alter_id: Math.round(alterId),
    flow: flow,
    tls: {
      enabled: tlsIn.enabled === true,
      server_name: str(tlsIn.server_name, 253),
      insecure: tlsIn.insecure === true,
      alpn: alpn,
      fingerprint: fingerprint,
      reality: {
        enabled: realityIn.enabled === true,
        public_key: str(realityIn.public_key, 64),
        short_id: str(realityIn.short_id, 16)
      }
    },
    transport: {
      type: ttype,
      path: str(trIn.path, 512),
      host: str(trIn.host, 253),
      service_name: str(trIn.service_name, 128)
    },
    group: str(raw.group === undefined || raw.group === null ? "" : raw.group, 32),
    favorite: raw.favorite === true
  }
}

function normalizeConfig(raw) {
  var out = { profiles: [], settings: defaultSettings() }
  if (!raw || typeof raw !== "object") return out
  var list = Array.isArray(raw.profiles) ? raw.profiles.slice(0, 100) : []
  var seen = {}
  var ids = {}
  for (var i = 0; i < list.length; i++) {
    var profile = normalizeProfile(list[i])
    if (!profile || seen[profile.id]) continue
    seen[profile.id] = true
    ids[profile.id] = true
    out.profiles.push(profile)
  }
  var s = raw.settings && typeof raw.settings === "object" ? raw.settings : {}
  if (MODES.indexOf(s.mode) !== -1) out.settings.mode = s.mode
  var port = Number(s.port)
  if (isFinite(port) && port >= 1024 && port <= 65535) out.settings.port = Math.round(port)
  var active = str(s.active_profile, 64)
  if (ID_RE.test(active) && ids[active]) out.settings.active_profile = active
  var chain = str(s.chain_profile, 64)
  if (ID_RE.test(chain) && ids[chain] && chain !== out.settings.active_profile) out.settings.chain_profile = chain
  out.settings.auto_connect = s.auto_connect === true
  out.settings.auto_reconnect = s.auto_reconnect === true
  var rotate = Number(s.rotate_minutes)
  if (isFinite(rotate) && rotate >= 0 && rotate <= 1440 && Math.floor(rotate) === rotate) {
    out.settings.rotate_minutes = rotate
  }
  out.settings.auto_failover = s.auto_failover === true
  var dns = str(s.dns_server, 253).trim().toLowerCase()
  if (dns !== "" && /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(dns) && dns.indexOf("..") === -1) {
    out.settings.dns_server = dns
  }
  if (DNS_STRATEGIES.indexOf(s.dns_strategy) !== -1) out.settings.dns_strategy = s.dns_strategy
  var mtu = Number(s.mtu)
  if (isFinite(mtu) && mtu >= 576 && mtu <= 9000 && Math.floor(mtu) === mtu) out.settings.mtu = mtu
  out.settings.bypass_domains = normalizeDomainList(s.bypass_domains, 100)
  out.settings.bypass_ips = normalizeIpList(s.bypass_ips, 100)
  out.settings.bypass_processes = normalizeProcessList(s.bypass_processes, 50)
  out.settings.block_domains = normalizeDomainList(s.block_domains, 100)
  return out
}

function normalizeRuntime(raw) {
  var out = defaultRuntime()
  if (!raw || typeof raw !== "object") return out
  out.running = raw.running === true
  out.mode = MODES.indexOf(raw.mode) !== -1 ? raw.mode : ""
  var pid = cleanId(raw.profile_id)
  out.profile_id = ID_RE.test(pid) ? pid : ""
  var chainPid = cleanId(raw.chain_profile_id)
  out.chain_profile_id = ID_RE.test(chainPid) ? chainPid : ""
  var port = Number(raw.port)
  if (isFinite(port) && port >= 0 && port <= 65535) out.port = Math.round(port)
  var pidNum = Number(raw.pid)
  if (isFinite(pidNum) && pidNum >= 0) out.pid = Math.round(pidNum)
  var started = Number(raw.started_at)
  if (isFinite(started) && started > 0) out.started_at = started
  out.error = cleanCode(raw.error)
  out.error_detail = str(raw.error_detail, 2000)
  out.system_proxy_applied = raw.system_proxy_applied === true
  return out
}

function normalizeEngine(raw) {
  var out = defaultEngine()
  if (!raw || typeof raw !== "object") return out
  out.installed = raw.installed === true
  out.path = str(raw.path, 512)
  out.version = str(raw.version, 80)
  out.tun_capable = raw.tun_capable === true
  out.getcap = raw.getcap === true
  out.setcap = raw.setcap === true
  return out
}

function parsePayload(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > 262144) {
    return { ok: false, error: "backend_failed", detail: "empty or oversized response" }
  }
  var raw
  try {
    raw = JSON.parse(text)
  } catch (e) {
    return { ok: false, error: "backend_failed", detail: "response was not JSON" }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "backend_failed", detail: "response was not an object" }
  }
  if (raw.ok !== true) {
    return {
      ok: false,
      error: cleanCode(raw.error) || "internal_error",
      detail: str(raw.detail, 2000)
    }
  }
  var out = {
    ok: true,
    version: str(raw.version, 24),
    config: normalizeConfig(raw.config),
    runtime: normalizeRuntime(raw.runtime),
    engine: normalizeEngine(raw.engine),
    log_tail: str(raw.log_tail, 2000)
  }
  out.has_status = !!(raw.config && typeof raw.config === "object" && raw.runtime && typeof raw.runtime === "object")
  if (raw.restored === true) out.restored = true
  var added = cleanId(raw.added_id)
  if (ID_RE.test(added)) out.added_id = added
  var saved = cleanId(raw.saved_id)
  if (ID_RE.test(saved)) out.saved_id = saved
  var addedCount = Number(raw.added_count)
  if (isFinite(addedCount) && addedCount >= 0 && addedCount <= 1000) out.added_count = Math.floor(addedCount)
  var skippedCount = Number(raw.skipped_count)
  if (isFinite(skippedCount) && skippedCount >= 0 && skippedCount <= 1000) out.skipped_count = Math.floor(skippedCount)
  if (typeof raw.link === "string" && raw.link.length > 0 && raw.link.length <= 8192) out.link = raw.link
  if (typeof raw.diagnostics === "string" && raw.diagnostics.length > 0) out.diagnostics = raw.diagnostics.slice(0, 20000)
  if (typeof raw.log_tail === "string" && raw.log_tail.length > 2000) out.log_tail = raw.log_tail.slice(0, 12000)
  return out
}

// Parses a JSON answer from a one-off command such as exit-ip or check.
// Returns null instead of throwing so callers can ignore transient failures.
function safeJson(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > 65536) return null
  var raw
  try {
    raw = JSON.parse(text)
  } catch (e) {
    return null
  }
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : null
}

function parseExitInfo(text) {
  var raw = safeJson(text)
  if (!raw || raw.ok !== true) return null
  var ip = str(raw.ip, 64)
  if (ip === "") return null
  var latency = Number(raw.latency_ms)
  return {
    ip: ip,
    country: str(raw.country, 80),
    city: str(raw.city, 80),
    isp: str(raw.isp, 120),
    country_code: str(raw.country_code, 2).toUpperCase(),
    latency_ms: isFinite(latency) && latency >= 0 && latency <= 600000 ? Math.round(latency) : 0
  }
}

function parseHealth(text) {
  var raw = safeJson(text)
  if (!raw || raw.ok !== true) return null
  var latency = Number(raw.latency_ms)
  return {
    healthy: raw.healthy === true,
    detail: str(raw.detail, 300),
    latency_ms: isFinite(latency) && latency >= 0 && latency <= 600000 ? Math.round(latency) : 0
  }
}

// Seconds since the tunnel started, rendered as HH:MM:SS for the status card.
function formatUptime(startedAt, nowMs) {
  var start = Number(startedAt)
  var now = Number(nowMs) / 1000
  if (!isFinite(start) || !isFinite(now) || start <= 0) return "00:00:00"
  var seconds = Math.max(0, Math.floor(now - start))
  if (seconds > 359999) seconds = 359999
  var h = Math.floor(seconds / 3600)
  var m = Math.floor((seconds % 3600) / 60)
  var s = seconds % 60
  function pad(n) { return n < 10 ? "0" + n : String(n) }
  return pad(h) + ":" + pad(m) + ":" + pad(s)
}

function profileMatches(profile, query) {
  if (!profile || typeof profile !== "object") return false
  var q = str(query, 64).trim().toLowerCase()
  if (q === "") return true
  var parts = [profile.name, profile.server, profile.type, protocolLabel(profile.type), ModelSafeStr(profile.username), ModelSafeStr(profile.group)]
  for (var i = 0; i < parts.length; i++) {
    if (String(parts[i] || "").toLowerCase().indexOf(q) !== -1) return true
  }
  return false
}

function ModelSafeStr(value) { return typeof value === "string" ? value : "" }

// Filters the visible server list. The default order keeps favorites pinned
// to the top; sortMode can be "name", "protocol" or "latency". A groupFilter
// of "" shows all groups, "#none" shows ungroupped servers and any other
// value matches the profile group exactly.
function filterProfiles(list, query, sortMode, latencies, groupFilter) {
  var out = []
  if (!Array.isArray(list)) return out
  var group = typeof groupFilter === "string" ? groupFilter : ""
  for (var i = 0; i < list.length; i++) {
    var item = list[i]
    if (!profileMatches(item, query)) continue
    if (group !== "") {
      var itemGroup = typeof item.group === "string" ? item.group : ""
      if (group === "#none") {
        if (itemGroup !== "") continue
      } else if (itemGroup !== group) {
        continue
      }
    }
    out.push({ profile: item, index: i })
  }
  var mode = typeof sortMode === "string" ? sortMode : "favorites"
  var map = latencies && typeof latencies === "object" ? latencies : {}
  out.sort(function (a, b) {
    if (mode === "name") return String(a.profile.name).localeCompare(String(b.profile.name)) || a.index - b.index
    if (mode === "protocol") {
      var pa = protocolLabel(a.profile.type)
      var pb = protocolLabel(b.profile.type)
      return pa.localeCompare(pb) || a.index - b.index
    }
    if (mode === "latency") {
      function rank(profile) {
        var entry = map[profile.id]
        if (!entry) return 1e9
        if (typeof entry.ms === "number") return entry.ms
        return 1e12
      }
      return rank(a.profile) - rank(b.profile) || a.index - b.index
    }
    var fa = a.profile.favorite === true ? 0 : 1
    var fb = b.profile.favorite === true ? 0 : 1
    if (fa !== fb) return fa - fb
    return a.index - b.index
  })
  var result = []
  for (var j = 0; j < out.length; j++) result.push(out[j].profile)
  return result
}

function supportsTls(type) {
  return type !== "shadowsocks" && type !== "socks"
}

function forcesTls(type) {
  return type === "trojan" || type === "hysteria2"
}

function supportsReality(type) {
  return type === "vless" || type === "trojan"
}

function supportsTransport(type) {
  return type === "vless" || type === "vmess" || type === "trojan"
}

function supportsFlow(type) {
  return type === "vless"
}

function supportsPassword(type) {
  return type === "trojan" || type === "shadowsocks" || type === "hysteria2" || type === "socks" || type === "http"
}

function supportsUsername(type) {
  return type === "socks" || type === "http"
}

function emptyProfile() {
  return {
    id: "",
    name: "",
    type: "vless",
    server: "",
    server_port: 443,
    uuid: "",
    username: "",
    password: "",
    method: "aes-256-gcm",
    security: "auto",
    alter_id: 0,
    flow: "",
    tls: {
      enabled: true,
      server_name: "",
      insecure: false,
      alpn: [],
      fingerprint: "chrome",
      reality: { enabled: false, public_key: "", short_id: "" }
    },
    transport: { type: "tcp", path: "", host: "", service_name: "" },
    group: "",
    favorite: false
  }
}

function draftFromProfile(profile) {
  var copy = normalizeProfile(profile)
  if (!copy) return emptyProfile()
  copy.tls.alpn = copy.tls.alpn.slice(0)
  return copy
}

// ---- traffic, connections, diagnostics and formatting helpers

function parseTrafficLine(line) {
  var raw = safeJson(line)
  if (!raw) return null
  var up = Number(raw.up)
  var down = Number(raw.down)
  if (!isFinite(up) || !isFinite(down) || up < 0 || down < 0) return null
  return { up: Math.min(up, 1e12), down: Math.min(down, 1e12) }
}

function parseConnections(text) {
  var raw = safeJson(text)
  if (!raw || raw.ok !== true) return null
  var active = Number(raw.active_connections)
  var down = Number(raw.download_total)
  var up = Number(raw.upload_total)
  var items = []
  if (Array.isArray(raw.items)) {
    for (var i = 0; i < raw.items.length && i < 30; i++) {
      var entry = raw.items[i]
      if (!entry || typeof entry !== "object") continue
      function count(v) {
        var n = Number(v)
        return isFinite(n) && n >= 0 && n <= 1e15 ? n : 0
      }
      items.push({
        id: str(entry.id, 24),
        host: str(entry.host, 120),
        destination: str(entry.destination, 80),
        network: str(entry.network, 12),
        download: count(entry.download),
        upload: count(entry.upload),
        chains: str(entry.chains, 160),
        rule: str(entry.rule, 64)
      })
    }
  }
  return {
    active: isFinite(active) && active >= 0 && active <= 100000 ? Math.round(active) : 0,
    download_total: isFinite(down) && down >= 0 && down <= 1e15 ? down : 0,
    upload_total: isFinite(up) && up >= 0 && up <= 1e15 ? up : 0,
    items: items
  }
}

function parseDiagnostics(text) {
  var raw = safeJson(text)
  if (!raw || raw.ok !== true) return null
  if (typeof raw.diagnostics !== "string" || raw.diagnostics.length === 0) return null
  return { diagnostics: raw.diagnostics.slice(0, 20000) }
}

function parseSpeedTest(text) {
  var raw = safeJson(text)
  if (!raw) return null
  if (raw.ok !== true) return { ok: false, error: cleanCode(raw.error) || "test_failed" }
  function num(v, max) {
    var n = Number(v)
    return isFinite(n) && n >= 0 && n <= max ? n : 0
  }
  return {
    ok: true,
    mbps: Math.round(num(raw.mbps, 100000) * 100) / 100,
    bytes: Math.round(num(raw.bytes, 20971520)),
    seconds: Math.round(num(raw.seconds, 120) * 100) / 100,
    latency_ms: Math.round(num(raw.latency_ms, 600000))
  }
}

function parseLogs(text) {
  var raw = safeJson(text)
  if (!raw || raw.ok !== true) return null
  return { log_tail: str(raw.log_tail, 12000) }
}

function formatBytes(value, perSecond) {
  var n = Number(value)
  if (!isFinite(n) || n < 0) n = 0
  var units = ["B", "KB", "MB", "GB", "TB"]
  var idx = 0
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024
    idx++
  }
  var text = idx === 0 ? String(Math.round(n)) : (n >= 100 ? n.toFixed(0) : (n >= 10 ? n.toFixed(1) : n.toFixed(2)))
  return text + " " + units[idx] + (perSecond ? "/s" : "")
}

function flagEmoji(code) {
  var c = str(code, 2).toUpperCase()
  if (!/^[A-Z]{2}$/.test(c)) return ""
  return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65, 0x1F1E6 + c.charCodeAt(1) - 65)
}

function modeLabel(mode) {
  if (mode === "proxy") return "proxy"
  if (mode === "local") return "local"
  return "tun"
}

// ---- backup, ping and miscellaneous helpers

function parseBackupExport(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > 1800000) return null
  var raw
  try {
    raw = JSON.parse(text)
  } catch (e) {
    return null
  }
  if (!raw || typeof raw !== "object" || raw.ok !== true) return null
  if (typeof raw.backup !== "string" || raw.backup.length < 8 || raw.backup.length > 1600000) return null
  if (!/^[A-Za-z0-9+/=]+$/.test(raw.backup)) return null
  var count = Number(raw.profile_count)
  return {
    backup: raw.backup,
    profile_count: isFinite(count) && count >= 0 && count <= 1000 ? Math.round(count) : 0
  }
}

function parsePing(text) {
  var raw = safeJson(text)
  if (!raw) return null
  if (raw.ok !== true) {
    return { ok: false, error: cleanCode(raw.error) || "test_failed" }
  }
  function bounded(v, fallback) {
    var n = Number(v)
    return isFinite(n) && n >= 0 && n <= 600000 ? Math.round(n) : fallback
  }
  var samples = []
  if (Array.isArray(raw.samples)) {
    for (var i = 0; i < raw.samples.length && i < 12; i++) {
      var value = Number(raw.samples[i])
      samples.push(isFinite(value) && value >= -1 && value <= 600000 ? Math.round(value) : -1)
    }
  }
  var loss = Number(raw.loss_percent)
  return {
    ok: true,
    profile_id: cleanId(raw.profile_id),
    ms: bounded(raw.latency_ms, 0),
    min_ms: bounded(raw.min_ms, 0),
    max_ms: bounded(raw.max_ms, 0),
    avg_ms: bounded(raw.avg_ms, 0),
    jitter_ms: bounded(raw.jitter_ms, 0),
    loss_percent: isFinite(loss) && loss >= 0 && loss <= 100 ? Math.round(loss) : 0,
    samples: samples
  }
}

function interfaceKind(profile) {
  if (!profile || typeof profile !== "object") return "unknown"
  if (profile.type === "http") return "HTTP"
  if (profile.type === "socks") return "SOCKS5"
  return "VPN"
}

function trafficRate(total, previous, seconds) {
  var a = Number(total)
  var b = Number(previous)
  var s = Number(seconds)
  if (!isFinite(a) || !isFinite(b) || !isFinite(s) || s <= 0 || a < b) return 0
  return Math.max(0, Math.min((a - b) / s, 1e12))
}
