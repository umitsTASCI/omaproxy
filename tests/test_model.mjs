// Unit tests for Model.js and the translation catalogs.
// Run from the plugin directory: node tests/test_model.mjs
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, "..")

const source = fs.readFileSync(path.join(root, "Model.js"), "utf8")
  .replace(/^\.pragma library\s*$/m, "")
const context = {}
vm.createContext(context)
vm.runInContext(source, context)
const M = context

function profile(overrides = {}) {
  return {
    id: "p-abc_123",
    name: "Node",
    type: "vless",
    server: "example.com",
    server_port: 443,
    uuid: "11111111-2222-3333-4444-555555555555",
    tls: {
      enabled: true,
      server_name: "example.com",
      alpn: ["h2"],
      fingerprint: "chrome",
      reality: { enabled: true, public_key: "PUBKEY", short_id: "abcd" }
    },
    transport: { type: "tcp", path: "", host: "", service_name: "" },
    ...overrides
  }
}

// ---- sanitizeTooltip: markup-shaped and control-character input is neutralised
{
  const hostile = "<img src=x onerror=alert(1)>\n\tcontrol\u0000chars " + "a".repeat(400)
  const clean = M.sanitizeTooltip(hostile, 160)
  assert.equal(clean.includes("<"), false)
  assert.equal(clean.includes(">"), false)
  assert.equal(clean.includes("\n"), false)
  assert.equal(clean.includes("\t"), false)
  assert.equal(clean.includes("\u0000"), false)
  assert.ok(clean.length <= 160)
  assert.match(clean, /^\u2039img src=x onerror=alert\(1\)\u203A controlchars/)
  assert.equal(M.sanitizeTooltip("line one\nline two", 80), "line one line two")
}

// ---- IPv6 and profile subtitles
{
  assert.equal(M.formatHostPort("2001:db8::1", 443), "[2001:db8::1]:443")
  assert.equal(M.formatHostPort("example.com", 443), "example.com:443")
  assert.equal(M.profileSubtitle(profile({ type: "shadowsocks", server: "::1", server_port: 8388 })), "Shadowsocks \u00B7 [::1]:8388")
}

// ---- payload parsing and normalization
{
  assert.equal(M.parsePayload("").ok, false)
  assert.equal(M.parsePayload("not json").error, "backend_failed")
  assert.equal(M.parsePayload("x".repeat(262145)).error, "backend_failed")
  const bad = M.parsePayload(JSON.stringify({ ok: false, error: "invalid_link", detail: "bad" }))
  assert.equal(bad.ok, false)
  assert.equal(bad.error, "invalid_link")
  const ok = M.parsePayload(JSON.stringify({
    ok: true,
    config: {
      profiles: [
        profile(),
        { ...profile(), id: "bad id" },
        { ...profile(), id: "p-abc_123" },
        { ...profile(), id: "p-two", type: "unknown" }
      ],
      settings: { mode: "proxy", port: 2080, active_profile: "p-abc_123", auto_connect: true }
    },
    runtime: { running: false, mode: "", profile_id: "", port: 0, pid: 0, started_at: 0, error: "", error_detail: "", system_proxy_applied: false },
    engine: { installed: true, path: "/usr/bin/sing-box", version: "sing-box version 1.14.7", tun_capable: false, getcap: true, setcap: true },
    log_tail: "log"
  }))
  assert.equal(ok.ok, true)
  assert.equal(ok.config.profiles.length, 1)
  assert.equal(ok.config.profiles[0].id, "p-abc_123")
  assert.equal(ok.config.profiles[0].tls.reality.enabled, true)
  assert.equal(ok.config.settings.mode, "proxy")
  assert.equal(ok.config.settings.auto_connect, true)
  // an active_profile pointing at a dropped profile is cleared
  const dangling = M.parsePayload(JSON.stringify({
    ok: true,
    config: { profiles: [], settings: { mode: "bogus", port: 80, active_profile: "p-missing", auto_connect: "yes" } },
    runtime: {}, engine: {}
  }))
  assert.equal(dangling.config.settings.mode, "tun")
  assert.equal(dangling.config.settings.port, 2080)
  assert.equal(dangling.config.settings.active_profile, "")
  assert.equal(dangling.config.settings.auto_connect, false)
  // hyphenated ids survive runtime/profile ids
  const withRuntime = M.parsePayload(JSON.stringify({
    ok: true,
    config: { profiles: [profile()], settings: { mode: "tun", port: 2080, active_profile: "p-abc_123", auto_connect: false } },
    runtime: { running: true, mode: "proxy", profile_id: "p-abc_123", port: 2080, pid: 42, started_at: 1, error: "", error_detail: "", system_proxy_applied: true },
    engine: {}
  }))
  assert.equal(withRuntime.runtime.profile_id, "p-abc_123")
  const added = M.parsePayload(JSON.stringify({
    ok: true,
    added_id: "p-new-1",
    config: { profiles: [], settings: {} }, runtime: {}, engine: {}
  }))
  assert.equal(added.added_id, "p-new-1")

  // ---- chain profile normalization (settings + runtime)
  assert.equal(M.defaultSettings().chain_profile, "")
  assert.equal(M.defaultRuntime().chain_profile_id, "")
  const chained = M.parsePayload(JSON.stringify({
    ok: true,
    config: {
      profiles: [profile(), { ...profile(), id: "p-chain" }],
      settings: { mode: "tun", port: 2080, active_profile: "p-abc_123", chain_profile: "p-chain", auto_connect: false }
    },
    runtime: {
      running: true, mode: "tun", profile_id: "p-abc_123", chain_profile_id: "p-chain",
      port: 2080, pid: 42, started_at: 1, error: "", error_detail: "", system_proxy_applied: false
    },
    engine: {}
  }))
  assert.equal(chained.ok, true)
  assert.equal(chained.config.settings.chain_profile, "p-chain")
  assert.equal(chained.runtime.chain_profile_id, "p-chain")
  // chain equal to active, missing, or malformed is dropped
  for (const chain of ["p-abc_123", "p-gone", "bad id", ""]) {
    const parsed = M.parsePayload(JSON.stringify({
      ok: true,
      config: { profiles: [profile()], settings: { mode: "tun", port: 2080, active_profile: "p-abc_123", chain_profile: chain } },
      runtime: { chain_profile_id: chain }, engine: {}
    }))
    assert.equal(parsed.config.settings.chain_profile, "", `chain ${JSON.stringify(chain)} should be dropped`)
    // runtime ids pass through cleanId(), which strips characters outside the id alphabet
    assert.equal(parsed.runtime.chain_profile_id, chain === "bad id" ? "badid" : chain)
  }
}

// ---- error mapping and catalogs
{
  const en = JSON.parse(fs.readFileSync(path.join(root, "i18n/en.json"), "utf8"))
  const tr = JSON.parse(fs.readFileSync(path.join(root, "i18n/tr.json"), "utf8"))
  assert.deepEqual(Object.keys(en).sort(), Object.keys(tr).sort())
  for (const [code, key] of Object.entries(M.ERROR_KEYS)) {
    assert.ok(en[key], `missing English string for ${code} (${key})`)
    assert.ok(tr[key], `missing Turkish string for ${code} (${key})`)
  }
  assert.equal(M.errorKey("tun_cap_missing"), "error.tun_cap_missing")
  assert.equal(M.errorKey("chain_missing"), "error.chain_missing")
  assert.equal(M.errorKey("clipboard_empty"), "error.clipboard_empty")
  assert.equal(M.errorKey("no_internet"), "error.no_internet")
  assert.equal(M.errorKey("tls_failed"), "error.tls_failed")
  assert.equal(M.errorKey("<script>"), "error.generic")
  assert.equal(M.errorKey(""), "")
  for (const key of ["notice.added", "notice.saved", "notice.deleted", "notice.installed", "notice.cap_granted", "notice.ip_changed", "notice.chained", "notice.clipboard_proxy", "settings.port_applied"]) {
    assert.ok(en[key] && tr[key], `missing notice string ${key}`)
  }
  for (const key of ["chain.title", "chain.second", "chain.off", "chain.desc", "chain.active_desc", "chain.first_tag", "chain.second_tag", "error.chain_missing"]) {
    assert.ok(en[key] && tr[key], `missing chain string ${key}`)
  }
  for (const key of ["action.ip_change", "action.ip_changing", "action.proxy_connect", "link.clipboard", "chain.clipboard", "chain.clipboard_tip", "error.clipboard_empty"]) {
    assert.ok(en[key] && tr[key], `missing action string ${key}`)
  }
  for (const key of Object.keys(en)) {
    const placeholders = (s) => (s.match(/%\d/g) || []).sort().join(",")
    if (typeof en[key] === "string") assert.equal(placeholders(en[key]), placeholders(tr[key]), `placeholder mismatch for ${key}`)
  }
  // Brand names and units should stay identical in both catalogs
  for (const key of ["app.name"]) assert.equal(en[key], tr[key])
}

// ---- protocol capability helpers
{
  assert.equal(M.supportsTls("shadowsocks"), false)
  assert.equal(M.forcesTls("trojan"), true)
  assert.equal(M.forcesTls("hysteria2"), true)
  assert.equal(M.supportsReality("vless"), true)
  assert.equal(M.supportsReality("vmess"), false)
  assert.equal(M.supportsFlow("vless"), true)
  assert.equal(M.supportsFlow("vmess"), false)
  assert.equal(M.supportsTransport("hysteria2"), false)
  const empty = M.emptyProfile()
  assert.equal(empty.type, "vless")
  assert.equal(empty.tls.enabled, true)
  assert.equal(empty.transport.type, "tcp")
  const draft = M.draftFromProfile(profile())
  draft.tls.alpn.push("http/1.1")
  assert.deepEqual(profile().tls.alpn, ["h2"])
}

// ---- new profile fields, favorites, search and SOCKS5 capability helpers
{
  assert.equal(M.protocolLabel("socks"), "SOCKS5")
  assert.equal(M.supportsTls("socks"), false)
  assert.equal(M.supportsPassword("socks"), true)
  assert.equal(M.supportsUsername("socks"), true)
  assert.equal(M.supportsUsername("vless"), false)
  assert.equal(M.defaultSettings().rotate_minutes, 0)
  assert.equal(M.defaultSettings().auto_failover, false)
  const parsed = M.parsePayload(JSON.stringify({
    ok: true,
    added_count: 3,
    skipped_count: 2,
    link: "vless://abc@example.com:443#A",
    config: {
      profiles: [
        profile({ id: "p-one", name: "Alpha", type: "socks", username: "user", favorite: true }),
        profile({ id: "p-two", name: "Beta", favorite: "yes" })
      ],
      settings: { mode: "proxy", port: 2080, active_profile: "p-one", rotate_minutes: 30, auto_failover: true }
    },
    runtime: {}, engine: {}
  }))
  assert.equal(parsed.ok, true)
  assert.equal(parsed.added_count, 3)
  assert.equal(parsed.skipped_count, 2)
  assert.equal(parsed.link, "vless://abc@example.com:443#A")
  assert.equal(parsed.config.profiles[0].favorite, true)
  assert.equal(parsed.config.profiles[0].username, "user")
  assert.equal(parsed.config.profiles[1].favorite, false)
  assert.equal(parsed.config.settings.rotate_minutes, 30)
  assert.equal(parsed.config.settings.auto_failover, true)
  const badSettings = M.parsePayload(JSON.stringify({
    ok: true,
    config: { profiles: [], settings: { rotate_minutes: 99999, auto_failover: "yes" } },
    runtime: {}, engine: {}
  }))
  assert.equal(badSettings.config.settings.rotate_minutes, 0)
  assert.equal(badSettings.config.settings.auto_failover, false)
}

// ---- exit info, health and uptime helpers
{
  const info = M.parseExitInfo(JSON.stringify({
    ok: true, ip: "203.0.113.9", country: "Turkey", city: "Istanbul", isp: "Example ISP", latency_ms: 142.4
  }))
  assert.equal(info.ip, "203.0.113.9")
  assert.equal(info.country, "Turkey")
  assert.equal(info.city, "Istanbul")
  assert.equal(info.isp, "Example ISP")
  assert.equal(info.latency_ms, 142)
  assert.equal(M.parseExitInfo(JSON.stringify({ ok: false, error: "not_connected" })), null)
  assert.equal(M.parseExitInfo("not json"), null)
  assert.equal(M.parseExitInfo(JSON.stringify({ ok: true, ip: "" })), null)
  const health = M.parseHealth(JSON.stringify({ ok: true, healthy: false, detail: "no_internet", latency_ms: 10 }))
  assert.equal(health.healthy, false)
  assert.equal(health.detail, "no_internet")
  assert.equal(M.parseHealth("x".repeat(70000)), null)
  assert.equal(M.formatUptime(0, Date.now()), "00:00:00")
  assert.equal(M.formatUptime(1000, 1000 * 1000), "00:00:00")
  assert.equal(M.formatUptime(1000, 1000 * 1000 + 3661000), "01:01:01")
  assert.equal(M.formatUptime(1000, 500), "00:00:00")
}

// ---- favorites sort first and search filters by name/server/protocol
{
  const list = [
    profile({ id: "p-one", name: "Istanbul", server: "tr.example.com", favorite: false }),
    profile({ id: "p-two", name: "Berlin", server: "de.example.com", favorite: true }),
    profile({ id: "p-three", name: "Local SOCKS", server: "127.0.0.1", type: "socks", favorite: true })
  ]
  const sorted = M.filterProfiles(list, "")
  assert.equal(Array.from(sorted, p => p.id).join(","), "p-two,p-three,p-one")
  assert.equal(Array.from(M.filterProfiles(list, "SOCKS"), p => p.id).join(","), "p-three")
  assert.equal(Array.from(M.filterProfiles(list, "de.example"), p => p.id).join(","), "p-two")
  assert.equal(M.filterProfiles(list, "nothing-matches").length, 0)
  assert.equal(M.filterProfiles(null, "").length, 0)
}

// ---- added export and subscription error strings exist in both catalogs
{
  const en = JSON.parse(fs.readFileSync(path.join(root, "i18n/en.json"), "utf8"))
  for (const key of ["error.sub_failed", "error.no_links", "error.export_failed", "stats.exit_ip", "settings.rotate", "servers.favorite", "servers.copy_link", "sub.add", "notice.link_copied", "notice.sub_added", "form.username"]) {
    assert.ok(en[key], `missing string ${key}`)
  }
  assert.equal(M.errorKey("sub_failed"), "error.sub_failed")
  assert.equal(M.errorKey("no_links"), "error.no_links")
  assert.equal(M.errorKey("export_failed"), "error.export_failed")
}

console.log("Model.js tests passed")
