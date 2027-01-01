import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// OmaProxy — a VLESS/VMess/Trojan/Shadowsocks/Hysteria2/SOCKS5/HTTP client
// for the bar, with a full dashboard popup.
//
// The QML side owns presentation and view state only. Every profile, config
// and process decision lives in scripts/omaproxy, reached through argv arrays
// (never a shell) and answered as one JSON object per command.
BarWidget {
  id: root

  moduleName: "io.github.umitstasci.omaproxy"

  readonly property string scriptPath: decodeURIComponent(String(Qt.resolvedUrl("scripts/omaproxy")).replace(/^file:\/\//, ""))
  readonly property string pythonPath: "/usr/bin/python3"

  readonly property color popupFg: Commons.Color.popups.text
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: Commons.Color.urgent
  readonly property color dim: Qt.darker(Commons.Color.popups.text, 1.45)

  signal linkAddsChanged()
  signal subImportsChanged()
  signal backupImportsChanged()

  // ---- view state
  property bool popupOpen: false
  property var appConfig: Model.normalizeConfig(null)
  property var runState: Model.normalizeRuntime(null)
  property var engineInfo: Model.normalizeEngine(null)
  property string version: ""
  property string logTail: ""
  property bool statusLoaded: false
  property bool initialHandled: false
  property bool busy: false
  property string busyKind: ""
  property string actionKind: ""
  property string pendingNotice: ""
  property string actionError: ""
  property string actionDetail: ""
  property string notice: ""
  property var noticeArgs: []
  property string page: "main"
  property string pageTab: "dashboard"
  property string deleteConfirmId: ""
  property string testingId: ""
  property string testTargetId: ""
  property bool pingingAll: false
  property var testQueue: []
  property var latencies: ({})
  property string statusStderr: ""
  property bool statusInFlight: false
  property bool resumeInFlight: false
  property bool actionStreamDone: false
  property bool actionExitDone: false
  property string actionStdout: ""
  property string actionStderr: ""
  property string searchQuery: ""
  property string groupFilter: ""
  property string sortMode: "favorites"
  property var exitInfo: ({})
  property bool exitInfoLoading: false
  property bool healthChecking: false
  property bool healthChecked: false
  property bool healthHealthy: false
  property string healthDetail: ""
  property int healthLatencyMs: -1
  property real lastHealthAt: 0
  property real lastAutoRotateAt: 0
  property double nowMs: Date.now()

  // live traffic from the engine's Clash API stream
  property real trafficUp: 0
  property real trafficDown: 0
  property var trafficDownSeries: []
  property var trafficUpSeries: []

  // connections, speed test, diagnostics, logs and backup tools
  property var connections: null
  property bool connectionsLoading: false
  property bool speedTesting: false
  property var speedResult: null
  property string speedError: ""
  property string diagnosticsText: ""
  property bool diagnosticsLoading: false
  property string logsText: ""
  property bool logsLoading: false
  property bool backupExporting: false
  property string backupExport: ""
  property int backupExportCount: 0
  property bool backupImporting: false
  property string backupImportMode: "merge"

  function profileById(id) {
    var list = root.profiles
    for (var i = 0; i < list.length; i++)
      if (list[i].id === id) return list[i]
    return null
  }

  function profileNameOrId(id) {
    var profile = root.profileById(id)
    return profile ? profile.name : (id || "")
  }

  // ---- derived backend state
  readonly property var profiles: root.appConfig.profiles
  readonly property var appSettings: root.appConfig.settings
  readonly property string routeMode: root.appSettings.mode === "proxy" ? "proxy"
    : (root.appSettings.mode === "local" ? "local" : "tun")
  readonly property string activeProfileId: root.appSettings.active_profile || ""
  readonly property var activeProfile: root.profileById(root.activeProfileId)
  readonly property string chainProfileId: root.appSettings.chain_profile || ""
  readonly property var chainProfile: root.profileById(root.chainProfileId)
  readonly property bool chainActive: root.chainProfileId !== "" && root.chainProfile !== null
    && root.activeProfile !== null && root.chainProfileId !== root.activeProfileId
  readonly property var chainOptions: {
    var options = [{ value: "", label: strings.t("chain.off") }]
    var list = root.profiles
    for (var i = 0; i < list.length; i++) {
      if (list[i].id === root.activeProfileId) continue
      options.push({ value: list[i].id, label: list[i].name })
    }
    return options
  }
  readonly property var filteredProfiles: Model.filterProfiles(root.profiles, root.searchQuery,
    root.sortMode, root.latencies, root.groupFilter)
  readonly property bool searching: root.searchQuery.trim() !== ""
  readonly property bool testAllBusy: root.testingId !== "" || (root.testQueue && root.testQueue.length > 0)
  readonly property string uptimeText: Model.formatUptime(root.runState.started_at, root.nowMs)
  readonly property string exitIpLabel: (root.exitInfo && typeof root.exitInfo.ip === "string" && root.exitInfo.ip !== "") ? root.exitInfo.ip : "\u2014"
  readonly property string exitLocationLabel: {
    if (!root.exitInfo || typeof root.exitInfo !== "object") return "\u2014"
    var parts = []
    if (root.exitInfo.country) parts.push(root.exitInfo.country)
    if (root.exitInfo.city) parts.push(root.exitInfo.city)
    return parts.length > 0 ? parts.join(" \u00B7 ") : "\u2014"
  }
  readonly property string exitIspLabel: (root.exitInfo && typeof root.exitInfo.isp === "string") ? root.exitInfo.isp : ""
  readonly property string healthLabel: {
    if (!root.connected) return ""
    if (root.healthChecking) return strings.t("health.checking")
    if (!root.healthChecked) return ""
    return root.healthHealthy ? strings.t("health.healthy") : strings.t("health.unhealthy")
  }
  readonly property string healthLatencyLabel: root.healthLatencyMs >= 0 ? String(root.healthLatencyMs) : ""
  readonly property color healthColor: (root.healthChecking || !root.healthChecked) ? root.dim : (root.healthHealthy ? root.accent : root.urgent)
  readonly property string routeName: {
    if (!root.activeProfile) return ""
    if (root.chainActive) return root.activeProfile.name + " \u2192 " + root.chainProfile.name
    return root.activeProfile.name
  }
  readonly property bool connected: root.runState.running === true
  readonly property bool working: root.busy || root.resumeInFlight
  readonly property bool toggleBusy: root.busyKind === "connect" || root.busyKind === "disconnect"
    || root.busyKind === "mode" || root.busyKind === "select"
    || root.busyKind === "proxy-connect" || root.busyKind === "ip-change"
    || root.busyKind === "clipboard-connect" || root.busyKind === "clipboard-chain"
    || root.busyKind === "network-settings" || root.busyKind === "routing-settings"
    || root.busyKind === "chain-swap"
  readonly property string errorCode: root.actionError !== "" ? root.actionError : root.runState.error
  readonly property string errorDetail: root.actionError !== "" ? root.actionDetail : root.runState.error_detail
  readonly property bool hasError: root.errorCode !== ""
  readonly property bool needsInstall: !root.engineInfo.installed
  readonly property bool needsCap: root.engineInfo.installed && !root.engineInfo.tun_capable
  readonly property bool engineNeedsSetup: root.needsInstall || (root.routeMode === "tun" && root.needsCap)

  readonly property int connActive: root.connections ? root.connections.active : 0
  readonly property real connDownTotal: root.connections ? root.connections.download_total : 0
  readonly property real connUpTotal: root.connections ? root.connections.upload_total : 0

  readonly property string modeLabel: root.routeMode === "proxy" ? strings.t("mode.proxy_short")
    : (root.routeMode === "local" ? strings.t("mode.local_short") : strings.t("mode.tun_short"))
  readonly property string connectedModeLabel: root.runState.mode === "proxy" ? strings.t("mode.proxy_short")
    : (root.runState.mode === "local" ? strings.t("mode.local_short") : strings.t("mode.tun_short"))
  readonly property string connectedName: {
    var id = root.runState.profile_id
    var name = root.profileNameOrId(id)
    if (name === "" && root.activeProfile) name = root.activeProfile.name
    var chainId = root.runState.chain_profile_id
    if (chainId !== "" && chainId !== id) {
      var chainName = root.profileNameOrId(chainId)
      if (chainName !== "") name += " \u2192 " + chainName
    }
    return name
  }

  readonly property string headerSubtitle: {
    if (root.connected) return strings.t("status.via").arg(root.connectedName).arg(root.connectedModeLabel)
    if (root.activeProfile) return strings.t("status.via").arg(root.routeName).arg(root.modeLabel)
    return strings.t("connect.no_profile")
  }

  readonly property string statusText: {
    if (root.toggleBusy) {
      if (root.busyKind === "disconnect") return strings.t("status.disconnecting")
      if (root.busyKind === "connect" || root.busyKind === "proxy-connect"
          || root.busyKind === "clipboard-connect" || root.busyKind === "clipboard-chain") return strings.t("status.connecting")
      if (root.busyKind === "ip-change") return strings.t("action.ip_changing")
      return strings.t("status.working")
    }
    if (root.resumeInFlight) return strings.t("status.connecting")
    return root.connected ? strings.t("status.connected") : strings.t("status.disconnected")
  }

  readonly property color statusColor: root.toggleBusy || root.resumeInFlight ? root.popupFg
    : root.connected ? root.accent
    : root.hasError ? root.urgent
    : root.dim

  readonly property string headerGlyph: root.connected
    ? (root.runState.mode === "proxy" ? Model.GLYPHS.proxy : (root.runState.mode === "local" ? "\u{F0425}" : Model.GLYPHS.tun))
    : (root.hasError ? Model.GLYPHS.alert : Model.GLYPHS.disconnected)

  readonly property string toggleLabel: {
    if (root.busyKind === "connect") return strings.t("connect.connecting")
    if (root.busyKind === "disconnect") return strings.t("connect.disconnecting")
    if (root.toggleBusy) return strings.t("status.working")
    return root.connected ? strings.t("connect.disconnect") : strings.t("connect.connect")
  }
  readonly property string toggleIcon: root.toggleBusy ? "\u{F0772}" : (root.connected ? "\u{F04DB}" : "\u{F0425}")

  readonly property string barGlyph: root.hasError ? Model.GLYPHS.alert
    : root.connected ? (root.runState.mode === "proxy" ? Model.GLYPHS.proxy : Model.GLYPHS.tun)
    : Model.GLYPHS.disconnected

  readonly property string tooltipText: {
    var text
    if (root.working) text = strings.t("tooltip.busy")
    else if (root.hasError) text = strings.t("tooltip.error").arg(strings.t(Model.errorKey(root.errorCode)))
    else if (root.connected) {
      var ip = root.exitInfo && typeof root.exitInfo.ip === "string" ? root.exitInfo.ip : ""
      if (ip !== "") text = strings.t("tooltip.connected_ip").arg(root.connectedName).arg(root.connectedModeLabel).arg(ip)
      else text = strings.t("tooltip.connected").arg(root.connectedName).arg(root.connectedModeLabel)
    }
    else text = strings.t("tooltip.disconnected")
    return Model.sanitizeTooltip(text, 160)
  }

  readonly property string noticeText: {
    if (root.notice === "") return ""
    var text = strings.t(root.notice)
    var args = root.noticeArgs || []
    if (args.length >= 1) text = text.arg(args[0])
    if (args.length >= 2) text = text.arg(args[1])
    return text
  }

  readonly property string pingSummaryLabel: {
    if (!root.profiles || root.profiles.length === 0) return ""
    var count = 0
    for (var i = 0; i < root.profiles.length; i++) {
      var entry = root.latencies[root.profiles[i].id]
      if (entry && (typeof entry.ms === "number" || typeof entry.error === "string")) count++
    }
    if (count === 0) return ""
    return strings.t("tools.ping_summary").arg(count).arg(root.profiles.length)
  }

  readonly property string tabTitleKey: "nav." + root.pageTab
  readonly property string tabSubtitleKey: "page." + root.pageTab + "_sub"

  // Height the editor wants when unconstrained. The popup adds its own padding.
  readonly property real editDesiredHeight: editorHeader.height + editorFooter.height
    + profileForm.implicitHeight + Style.space(20)

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  function close() {
    root.popupOpen = false
  }

  // ---------------------------------------------------------------- backend

  function applyResult(result) {
    root.appConfig = result.config
    root.runState = result.runtime
    root.engineInfo = result.engine
    root.logTail = result.log_tail || ""
    if (result.version) root.version = result.version
    root.statusLoaded = true
    if (!result.runtime.running) {
      if (root.exitInfo && root.exitInfo.ip) root.exitInfo = ({})
      root.healthChecked = false
      root.healthDetail = ""
      root.healthLatencyMs = -1
      if (result.runtime.error === "engine_exited" && root.appSettings.auto_reconnect
          && root.activeProfileId !== "" && !root.busy && !root.resumeInFlight) {
        autoReconnectTimer.restart()
      }
    }
  }

  function applyStatus(result) {
    root.applyResult(result)
    if (!root.initialHandled) {
      root.initialHandled = true
      var s = result.config.settings
      if (s.auto_connect && !result.runtime.running && s.active_profile !== "") root.startResume()
    }
  }

  function handleStatusOutput(text) {
    var result = Model.parsePayload(text)
    if (!result.ok) {
      root.actionError = result.error
      root.actionDetail = result.detail || (root.statusStderr || "").slice(0, 1000)
      return
    }
    root.applyStatus(result)
  }

  function refreshStatus() {
    if (root.statusInFlight || statusProc.running) return
    root.statusInFlight = true
    root.statusStderr = ""
    statusProc.running = true
    statusWatchdog.restart()
  }

  function startResume() {
    if (resumeProc.running || root.busy) return
    root.resumeInFlight = true
    resumeProc.running = true
    resumeWatchdog.restart()
  }

  function runAction(kind, args, timeoutMs, successNotice) {
    if (root.busy || actionProc.running) return false
    root.busy = true
    root.busyKind = kind
    root.actionKind = kind
    root.pendingNotice = successNotice || ""
    root.actionError = ""
    root.actionDetail = ""
    root.notice = ""
    root.noticeArgs = []
    root.actionStdout = ""
    root.actionStderr = ""
    root.actionStreamDone = false
    root.actionExitDone = false
    actionProc.command = [root.pythonPath, "-E", "-s", root.scriptPath].concat(args)
    actionProc.running = true
    actionWatchdog.interval = timeoutMs > 0 ? timeoutMs : 20000
    actionWatchdog.restart()
    return true
  }

  function maybeFinishAction() {
    if (!root.busy || !root.actionStreamDone || !root.actionExitDone) return
    var kind = root.actionKind
    var noticeKey = root.pendingNotice
    var raw = root.actionStdout
    root.busy = false
    root.busyKind = ""
    root.actionKind = ""
    root.pendingNotice = ""
    actionWatchdog.stop()

    var result = Model.parsePayload(raw)
    if (!result.ok) {
      if (result.error === "backend_failed" && root.actionStderr !== "")
        result.detail = root.actionStderr.slice(0, 1000)
      root.actionError = result.error
      root.actionDetail = result.detail
      return
    }

    root.applyResult(result)
    root.actionError = ""
    root.actionDetail = ""

    // Start/check failures arrive as a valid payload with runtime.error.
    if (result.runtime.error !== "") return

    root.noticeArgs = []
    if (kind === "import-sub") {
      var addedCount = typeof result.added_count === "number" ? result.added_count : 0
      if (addedCount > 0) {
        root.notice = "notice.sub_added"
        root.noticeArgs = [addedCount]
        root.subImportsChanged()
      } else {
        root.notice = "notice.sub_none"
      }
      root.pruneLatencies()
    } else if (kind === "export-link") {
      if (typeof result.link === "string" && result.link !== "") {
        try { Quickshell.clipboardText = result.link } catch (e) { }
        root.notice = "notice.link_copied"
      }
    } else if (kind === "backup-import") {
      if (result.restored === true) {
        root.notice = "notice.backup_restored"
      } else {
        root.notice = "notice.backup_merged"
        root.noticeArgs = [result.added_count || 0, result.skipped_count || 0]
      }
      root.backupImportsChanged()
      root.pruneLatencies()
    } else if (kind === "ip-change") {
      if (result.ip_changed === true) {
        var newIp = typeof result.rotated_new_ip === "string" ? result.rotated_new_ip : ""
        if (newIp !== "") {
          root.notice = "notice.ip_changed_to"
          root.noticeArgs = [newIp]
        } else {
          root.notice = "notice.ip_changed"
        }
      } else if (result.ip_unchanged === true) {
        root.notice = "notice.ip_unchanged"
      } else if (result.rotate_failed === true) {
        root.notice = "notice.rotate_failed"
      } else if (noticeKey !== "") {
        root.notice = noticeKey
      }
    } else if (noticeKey !== "") {
      root.notice = noticeKey
    }

    if (kind === "add-link") {
      root.linkAddsChanged()
      root.pruneLatencies()
    } else if (kind === "save-profile") {
      root.page = "main"
    } else if (kind === "delete-profile") {
      root.deleteConfirmId = ""
      root.pruneLatencies()
    } else if (kind === "import-sub") {
      root.pruneLatencies()
    }
    if (kind === "connect" || kind === "disconnect" || kind === "mode" || kind === "select"
        || kind === "proxy-connect" || kind === "ip-change"
        || kind === "clipboard-connect" || kind === "clipboard-chain"
        || kind === "network-settings" || kind === "routing-settings" || kind === "chain-swap") {
      root.deleteConfirmId = ""
      if (result.runtime.running) {
        root.nowMs = Date.now()
        root.healthChecked = true
        root.healthHealthy = true
        root.healthDetail = ""
        root.healthLatencyMs = -1
        root.lastHealthAt = Date.now()
        root.fetchExitInfo()
      }
    }
  }

  function pruneLatencies() {
    var keep = {}
    for (var i = 0; i < root.profiles.length; i++) keep[root.profiles[i].id] = true
    var next = {}
    var changed = false
    for (var key in root.latencies) {
      if (keep[key]) next[key] = root.latencies[key]
      else changed = true
    }
    if (changed) root.latencies = next
  }

  function setLatency(id, value) {
    if (!id) return
    var next = {}
    for (var key in root.latencies)
      if (Object.prototype.hasOwnProperty.call(root.latencies, key)) next[key] = root.latencies[key]
    next[id] = value
    root.latencies = next
  }

  function startNextTest() {
    if (root.testingId !== "" || testProc.running) return
    if (!root.testQueue || root.testQueue.length === 0) {
      root.pingingAll = false
      return
    }
    var remaining = root.testQueue.slice(0)
    var id = remaining.shift()
    root.testQueue = remaining
    if (typeof id !== "string" || id === "") {
      root.startNextTest()
      return
    }
    root.testingId = id
    root.testTargetId = id
    testProc.currentId = id
    testProc.resultReceived = false
    testProc.command = [root.pythonPath, "-E", "-s", root.scriptPath, "ping", id]
    testProc.running = true
    testWatchdog.restart()
  }

  function testProfile(id) {
    if (root.testAllBusy || root.testingId !== "" || testProc.running || typeof id !== "string" || id === "") return
    root.pingingAll = false
    root.testQueue = [id]
    root.startNextTest()
  }

  function testAllProfiles() {
    if (root.testAllBusy || root.testingId !== "" || testProc.running) return
    var ids = []
    for (var i = 0; i < root.profiles.length; i++) ids.push(root.profiles[i].id)
    if (ids.length === 0) return
    root.pingingAll = true
    root.testQueue = ids
    root.startNextTest()
  }

  function pingAllProfiles() {
    root.testAllProfiles()
  }

  function handleTestOutput(text) {
    var parsed = Model.parsePing(text)
    var id = root.testTargetId
    if (!id) return
    testProc.resultReceived = true
    if (parsed && parsed.ok) {
      root.setLatency(id, {
        ms: parsed.ms,
        min_ms: parsed.min_ms,
        max_ms: parsed.max_ms,
        avg_ms: parsed.avg_ms,
        jitter_ms: parsed.jitter_ms,
        loss_percent: parsed.loss_percent
      })
    } else {
      root.setLatency(id, { error: parsed ? parsed.error : "test_failed" })
    }
  }

  function latencyLabel(id) {
    if (root.testingId === id) return ""
    var entry = root.latencies[id]
    if (!entry) return ""
    if (typeof entry.ms === "number") return strings.t("servers.latency").arg(Commons.I18n.formatNumber(entry.ms))
    return "\u2014"
  }

  function latencyColor(id) {
    if (root.testingId === id) return root.popupFg
    var entry = root.latencies[id]
    if (!entry) return root.dim
    if (typeof entry.ms === "number") {
      if (entry.ms < 150) return root.accent
      if (entry.ms < 400) return root.popupFg
      return root.urgent
    }
    return root.urgent
  }

  function latencyTooltip(id) {
    var entry = root.latencies[id]
    if (!entry) return strings.t("servers.ping")
    if (typeof entry.ms === "number") {
      var jitter = typeof entry.jitter_ms === "number" ? entry.jitter_ms : 0
      var loss = typeof entry.loss_percent === "number" ? entry.loss_percent : 0
      return strings.t("servers.latency_detail").arg(entry.ms).arg(jitter).arg(loss)
    }
    if (typeof entry.error === "string" && entry.error !== "") return strings.t(Model.errorKey(entry.error))
    return strings.t("servers.ping")
  }

  // ---------------------------------------------------------------- traffic

  function handleTrafficLine(line) {
    var parsed = Model.parseTrafficLine(line)
    if (!parsed) return
    root.trafficUp = parsed.up
    root.trafficDown = parsed.down
    var maxSamples = 48
    var nextDown = root.trafficDownSeries.slice(-(maxSamples - 1))
    nextDown.push(parsed.down)
    root.trafficDownSeries = nextDown
    var nextUp = root.trafficUpSeries.slice(-(maxSamples - 1))
    nextUp.push(parsed.up)
    root.trafficUpSeries = nextUp
  }

  function startTrafficStream() {
    if (!root.connected || trafficProc.running) return
    trafficProc.running = true
  }

  function stopTrafficStream() {
    trafficRestartTimer.stop()
    if (trafficProc.running) trafficProc.running = false
  }

  // ---------------------------------------------------------------- actions

  function toggleConnection() {
    if (root.busy) return
    if (root.connected) root.runAction("disconnect", ["down"], 15000, "")
    else root.runAction("connect", ["up", "{}"], 25000, "")
  }

  function connectProxy() {
    if (root.busy) return
    root.runAction("proxy-connect", ["up", JSON.stringify({ mode: "proxy" })], 25000, "")
  }

  function changeIp() {
    if (root.busy) return
    root.runAction("ip-change", ["rotate"], 90000, "notice.ip_changed")
  }

  function clipboardLink() {
    var raw = ""
    try { raw = String(Quickshell.clipboardText || "") } catch (e) { raw = "" }
    return raw.trim().slice(0, 8192)
  }

  function clipboardProxyConnect() {
    if (root.busy) return
    var uri = root.clipboardLink()
    if (uri === "") {
      root.actionError = "clipboard_empty"
      root.actionDetail = ""
      root.notice = ""
      return
    }
    root.runAction("clipboard-connect", ["quick-proxy", uri], 45000, "notice.clipboard_proxy")
  }

  function chainFromClipboard() {
    if (root.busy) return
    var uri = root.clipboardLink()
    if (uri === "") {
      root.actionError = "clipboard_empty"
      root.actionDetail = ""
      root.notice = ""
      return
    }
    root.runAction("clipboard-chain", ["chain-link", uri], 45000, "notice.chained")
  }

  function toggleFavorite(id) {
    if (root.busy || typeof id !== "string" || id === "") return
    root.runAction("favorite", ["favorite-profile", id], 10000, "")
  }

  function copyShareLink(id) {
    if (root.busy || typeof id !== "string" || id === "") return
    root.runAction("export-link", ["export-link", id], 12000, "")
  }

  function duplicateProfile(id) {
    if (root.busy || typeof id !== "string" || id === "") return
    root.runAction("duplicate-profile", ["duplicate-profile", id], 12000, "notice.duplicated")
  }

  function addLink(text) {
    if (root.busy) return
    var uri = String(text || "").trim()
    if (uri === "") return
    root.runAction("add-link", ["add-link", uri], 12000, "notice.added")
  }

  function addSubscription(text) {
    if (root.busy) return
    var url = String(text || "").trim()
    if (url === "") return
    root.runAction("import-sub", ["import-sub", url], 45000, "")
  }

  function fetchExitInfo() {
    if (!root.connected || root.exitInfoLoading || exitIpProc.running) return
    root.exitInfoLoading = true
    exitIpProc.running = true
    exitIpWatchdog.restart()
  }

  function handleExitOutput(text) {
    root.exitInfoLoading = false
    var info = Model.parseExitInfo(text)
    if (info) root.exitInfo = info
    else if (!root.connected) root.exitInfo = ({})
  }

  function checkHealth() {
    if (!root.connected || root.healthChecking || checkProc.running) return
    root.healthChecking = true
    root.lastHealthAt = Date.now()
    checkProc.running = true
    checkWatchdog.restart()
  }

  function handleHealthOutput(text) {
    root.healthChecking = false
    var result = Model.parseHealth(text)
    if (!result) return
    root.healthChecked = true
    root.healthHealthy = result.healthy
    root.healthDetail = result.detail
    root.healthLatencyMs = result.healthy ? result.latency_ms : -1
    if (!result.healthy && root.appSettings.auto_failover && root.connected && !root.busy) {
      var now = Date.now()
      if (now - root.lastAutoRotateAt > 60000) {
        root.lastAutoRotateAt = now
        root.changeIp()
      }
    }
  }

  function setRotateMinutes(value) {
    if (root.busy) return
    var minutes = parseInt(String(value), 10)
    if (!isFinite(minutes) || minutes < 0 || minutes > 1440) return
    if (minutes === root.appSettings.rotate_minutes) return
    root.runAction("settings", ["settings", JSON.stringify({ rotate_minutes: minutes })], 10000, "notice.settings_saved")
  }

  function setAutoFailover(value) {
    if (root.busy) return
    root.runAction("settings", ["settings", JSON.stringify({ auto_failover: value === true })], 10000, "notice.settings_saved")
  }

  function setAutoConnect(value) {
    if (root.busy) return
    root.runAction("settings", ["settings", JSON.stringify({ auto_connect: value === true })], 10000, "notice.settings_saved")
  }

  function setAutoReconnect(value) {
    if (root.busy) return
    root.runAction("settings", ["settings", JSON.stringify({ auto_reconnect: value === true })], 10000, "notice.settings_saved")
  }

  function setMode(value) {
    if (root.busy || Model.MODES.indexOf(value) === -1 || value === root.routeMode) return
    if (root.connected) root.runAction("mode", ["up", JSON.stringify({ mode: value })], 25000, "")
    else root.runAction("settings", ["settings", JSON.stringify({ mode: value })], 10000, "")
  }

  function setDnsStrategy(value) {
    if (root.busy || Model.DNS_STRATEGIES.indexOf(value) === -1) return
    if (value === root.appSettings.dns_strategy) return
    if (root.connected) root.runAction("network-settings",
      ["up", JSON.stringify({ force: true, dns_strategy: value })], 30000, "notice.network_saved")
    else root.runAction("network-settings",
      ["settings", JSON.stringify({ dns_strategy: value })], 10000, "notice.network_saved")
  }

  function applyNetworkSettings(portText, dnsText, mtuText) {
    if (root.busy) return
    var port = parseInt(String(portText || "").trim(), 10)
    var mtu = parseInt(String(mtuText || "").trim(), 10)
    var dns = String(dnsText || "").trim()
    if (!isFinite(port) || port < 1024 || port > 65535 || !isFinite(mtu) || mtu < 576 || mtu > 9000 || dns === "") {
      root.actionError = "invalid_input"
      root.actionDetail = ""
      root.notice = ""
      return
    }
    var payload = { port: port, dns_server: dns, mtu: mtu }
    if (root.connected) {
      var overrides = { force: true, port: port, dns_server: dns, mtu: mtu }
      root.runAction("network-settings", ["up", JSON.stringify(overrides)], 30000, "notice.network_saved")
    } else {
      root.runAction("network-settings", ["settings", JSON.stringify(payload)], 10000, "notice.network_saved")
    }
  }

  function saveRouting(bypassDomains, bypassIps, bypassProcesses, blockDomains) {
    if (root.busy) return
    var payload = {
      bypass_domains: String(bypassDomains || ""),
      bypass_ips: String(bypassIps || ""),
      bypass_processes: String(bypassProcesses || ""),
      block_domains: String(blockDomains || "")
    }
    if (root.connected) {
      var overrides = {
        force: true,
        bypass_domains: payload.bypass_domains,
        bypass_ips: payload.bypass_ips,
        bypass_processes: payload.bypass_processes,
        block_domains: payload.block_domains
      }
      root.runAction("routing-settings", ["up", JSON.stringify(overrides)], 30000, "notice.routing_saved")
    } else {
      root.runAction("routing-settings", ["settings", JSON.stringify(payload)], 10000, "notice.routing_saved")
    }
  }

  function selectProfile(id) {
    if (root.busy || typeof id !== "string" || id === "") return
    root.deleteConfirmId = ""
    var overrides = { profile_id: id }
    // Picking the exit server as active reverses the chain instead of
    // dropping into an invalid state where both hops are the same profile.
    if (root.chainActive && id === root.chainProfileId && root.activeProfileId !== "")
      overrides.chain_profile = root.activeProfileId
    if (root.connected) root.runAction("select", ["up", JSON.stringify(overrides)], 25000, "")
    else root.runAction("settings", ["settings", JSON.stringify(overrides)], 10000, "")
  }

  function setChain(id) {
    if (root.busy || typeof id !== "string") return
    if (id !== "" && (id === root.activeProfileId || root.profileById(id) === null)) return
    if (id === root.chainProfileId) return
    if (root.connected) root.runAction("select", ["up", JSON.stringify({ chain_profile: id })], 25000, "")
    else root.runAction("settings", ["settings", JSON.stringify({ chain_profile: id })], 10000, "")
  }

  function swapChain() {
    if (root.busy || !root.chainActive) return
    var first = root.activeProfileId
    var second = root.chainProfileId
    if (root.connected) {
      root.runAction("chain-swap", ["up", JSON.stringify({ profile_id: second, chain_profile: first })],
        25000, "notice.chain_swapped")
    } else {
      root.runAction("chain-swap", ["settings", JSON.stringify({ profile_id: second, chain_profile: first })],
        10000, "notice.chain_swapped")
    }
  }

  function openNewProfile() {
    if (root.busy) return
    root.actionError = ""
    root.actionDetail = ""
    profileForm.load(Model.emptyProfile())
    root.page = "edit"
    editFlick.contentY = 0
  }

  function openEditProfile(profile) {
    if (root.busy || !profile) return
    root.actionError = ""
    root.actionDetail = ""
    profileForm.load(Model.draftFromProfile(profile))
    root.page = "edit"
    editFlick.contentY = 0
  }

  function cancelEdit() {
    if (root.busy) return
    root.actionError = ""
    root.actionDetail = ""
    root.page = "main"
  }

  function submitProfile(profile) {
    if (root.busy) return
    root.runAction("save-profile", ["save-profile", JSON.stringify(profile)], 12000, "notice.saved")
  }

  function deleteProfile(id) {
    if (root.busy || typeof id !== "string" || id === "") return
    root.runAction("delete-profile", ["delete-profile", id], 12000, "notice.deleted")
  }

  function installEngine() {
    if (root.busy) return
    root.runAction("setup-install", ["setup-install"], 600000, "notice.installed")
  }

  function grantTun() {
    if (root.busy) return
    root.runAction("setup-cap", ["setup-cap"], 180000, "notice.cap_granted")
  }

  function setSearchQuery(value) {
    root.searchQuery = String(value || "").slice(0, 64)
  }

  function setGroupFilter(value) {
    root.groupFilter = String(value || "").slice(0, 32)
  }

  function setSortMode(value) {
    if (value !== "favorites" && value !== "name" && value !== "protocol" && value !== "latency") return
    root.sortMode = value
  }

  function gotoTab(tab) {
    if (tab !== "dashboard" && tab !== "servers" && tab !== "chain" && tab !== "import"
        && tab !== "tools" && tab !== "settings" && tab !== "logs") return
    root.pageTab = tab
    root.deleteConfirmId = ""
    root.notice = ""
    root.noticeArgs = []
    if (tab === "logs") root.runLogs()
    else if (tab === "tools") {
      if (root.connected) root.fetchConnections()
    } else if (tab === "settings") {
      settingsPage.syncFields()
    }
  }

  // ---------------------------------------------------------------- tools

  function runSpeedTest() {
    if (root.speedTesting || speedProc.running) return
    root.speedError = ""
    if (!root.connected) {
      root.speedError = "not_connected"
      return
    }
    root.speedTesting = true
    speedProc.running = true
    speedWatchdog.restart()
  }

  function handleSpeedOutput(text) {
    var parsed = Model.parseSpeedTest(text)
    if (parsed && parsed.ok) {
      root.speedResult = parsed
      root.speedError = ""
    } else {
      root.speedError = parsed ? parsed.error : "test_failed"
    }
  }

  function fetchConnections() {
    if (!root.connected) {
      root.connections = null
      return
    }
    if (root.connectionsLoading || connectionsProc.running) return
    root.connectionsLoading = true
    connectionsProc.running = true
    connectionsWatchdog.restart()
  }

  function handleConnectionsOutput(text) {
    var parsed = Model.parseConnections(text)
    if (parsed) root.connections = parsed
    else if (!root.connected) root.connections = null
  }

  function runDiagnostics() {
    if (root.diagnosticsLoading || diagnosticsProc.running) return
    root.diagnosticsLoading = true
    diagnosticsProc.running = true
    diagnosticsWatchdog.restart()
  }

  function handleDiagnosticsOutput(text) {
    var parsed = Model.parseDiagnostics(text)
    if (parsed) root.diagnosticsText = parsed.diagnostics
    else if (text !== "") {
      var raw = Model.safeJson(text)
      if (raw && raw.ok !== true) {
        root.actionError = Model.cleanCode(raw.error) || "backend_failed"
        root.actionDetail = ""
      }
    }
  }

  function copyDiagnostics() {
    if (root.diagnosticsText === "") return
    try { Quickshell.clipboardText = root.diagnosticsText } catch (e) { }
    root.notice = "notice.diag_copied"
    root.noticeArgs = []
  }

  function runLogs() {
    if (root.logsLoading || logsProc.running) return
    root.logsLoading = true
    logsProc.running = true
    logsWatchdog.restart()
  }

  function handleLogsOutput(text) {
    var parsed = Model.parseLogs(text)
    if (parsed) root.logsText = parsed.log_tail
    Qt.callLater(function () { if (root.pageTab === "logs") logsPage.scrollToEnd() })
  }

  function copyLogs() {
    var text = root.logsText !== "" ? root.logsText : root.logTail
    if (text === "") return
    try { Quickshell.clipboardText = text } catch (e) { }
    root.notice = "notice.logs_copied"
    root.noticeArgs = []
  }

  // ---------------------------------------------------------------- backup

  function runBackupExport() {
    if (root.backupExporting || backupExportProc.running) return
    root.backupExporting = true
    root.backupExport = ""
    root.backupExportCount = 0
    backupExportProc.running = true
    backupExportWatchdog.restart()
  }

  function handleBackupExportOutput(text) {
    var parsed = Model.parseBackupExport(text)
    if (parsed) {
      root.backupExport = parsed.backup
      root.backupExportCount = parsed.profile_count
      root.notice = "notice.backup_ready"
      root.noticeArgs = []
    } else if (text !== "") {
      root.actionError = "backend_failed"
      root.actionDetail = ""
    }
  }

  function copyBackup() {
    if (root.backupExport === "") return
    try { Quickshell.clipboardText = root.backupExport } catch (e) { }
    root.notice = "notice.backup_copied"
    root.noticeArgs = []
  }

  function setBackupImportMode(value) {
    if (value === "merge" || value === "replace") root.backupImportMode = value
  }

  function importBackup(text) {
    if (root.busy || root.backupImporting || backupImportProc.running) return
    var raw = String(text || "").trim()
    if (raw === "" || raw.length > 2000000) {
      root.actionError = "invalid_input"
      root.actionDetail = ""
      root.notice = ""
      return
    }
    root.actionError = ""
    root.actionDetail = ""
    root.notice = ""
    root.noticeArgs = []
    root.backupImporting = true
    backupImportProc.pendingText = raw
    backupImportProc.command = [root.pythonPath, "-E", "-s", root.scriptPath, "backup-import", root.backupImportMode]
    backupImportProc.running = true
    backupImportWatchdog.restart()
  }

  function handleBackupImportOutput(text) {
    var result = Model.parsePayload(text)
    if (!result.ok) {
      root.actionError = result.error
      root.actionDetail = result.detail
      return
    }
    root.applyResult(result)
    root.actionError = ""
    root.actionDetail = ""
    root.noticeArgs = []
    if (result.restored === true) {
      root.notice = "notice.backup_restored"
    } else {
      root.notice = "notice.backup_merged"
      root.noticeArgs = [result.added_count || 0, result.skipped_count || 0]
    }
    root.backupImportsChanged()
    root.pruneLatencies()
  }

  onPopupOpenChanged: {
    if (popupOpen) {
      root.page = "main"
      root.pageTab = "dashboard"
      root.deleteConfirmId = ""
      root.notice = ""
      root.noticeArgs = []
      root.searchQuery = ""
      root.groupFilter = ""
      root.sortMode = "favorites"
      root.refreshStatus()
      if (root.connected) {
        root.fetchExitInfo()
        if (Date.now() - root.lastHealthAt > 30000) root.checkHealth()
        root.fetchConnections()
      }
    }
  }

  onNoticeChanged: {
    if (root.notice === "") {
      noticeTimer.stop()
    } else {
      noticeTimer.restart()
    }
  }

  onConnectedChanged: {
    if (root.connected) {
      root.nowMs = Date.now()
      root.trafficUp = 0
      root.trafficDown = 0
      root.trafficDownSeries = []
      root.trafficUpSeries = []
      root.startTrafficStream()
      root.fetchExitInfo()
      root.fetchConnections()
    } else {
      root.stopTrafficStream()
      root.exitInfo = ({})
      root.healthChecked = false
      root.healthChecking = false
      root.healthDetail = ""
      root.healthLatencyMs = -1
      root.trafficUp = 0
      root.trafficDown = 0
      root.trafficDownSeries = []
      root.trafficUpSeries = []
      root.connections = null
      root.connectionsLoading = false
      root.speedTesting = false
      root.speedError = ""
    }
  }

  Component.onCompleted: {
    root.initialHandled = false
    root.refreshStatus()
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // ---------------------------------------------------------------- bar mark

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.barGlyph
    active: root.connected || root.hasError
    tooltipText: root.tooltipText
    onPressed: function (mouseButton) {
      if (mouseButton === Qt.RightButton) root.toggleConnection()
      else root.popupOpen = !root.popupOpen
    }
  }

  // ---------------------------------------------------------------- popup

  KeyboardPanel {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    centerOnBar: true
    contentWidth: popup.fittedContentWidth(Style.space(968), Style.space(1060))
    contentHeight: popup.fittedContentHeight(root.page === "edit" ? root.editDesiredHeight : Style.space(672), Style.space(820))

    // ============================================================ dashboard view
    Item {
      id: mainView
      anchors.fill: parent
      visible: root.page === "main"

      // ---- top bar
      Row {
        id: topBar
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        height: Math.max(headerGlyphText.implicitHeight, headerBrandCol.implicitHeight)
        spacing: Style.space(10)

        Text {
          id: headerGlyphText
          textFormat: Text.PlainText
          text: root.headerGlyph
          color: root.connected ? root.accent : (root.hasError ? root.urgent : root.dim)
          font.family: Style.font.family
          font.pixelSize: Style.font.iconLarge
          anchors.verticalCenter: parent.verticalCenter
        }

        Column {
          id: headerBrandCol
          width: parent.width - headerGlyphText.width - statusBlock.width - 2 * parent.spacing
          spacing: Style.space(2)
          anchors.verticalCenter: parent.verticalCenter

          Row {
            width: parent.width
            spacing: Style.space(7)

            Text {
              textFormat: Text.PlainText
              text: strings.t("app.name")
              color: root.popupFg
              font.family: Style.font.family
              font.pixelSize: Style.font.heading
              font.bold: true
              anchors.verticalCenter: parent.verticalCenter
            }

            Badge {
              visible: root.version !== ""
              text: root.version !== "" ? strings.t("header.version").arg(root.version) : ""
              tint: root.accent
              foreground: root.popupFg
              anchors.verticalCenter: parent.verticalCenter
            }

            Badge {
              text: root.modeLabel
              tint: root.connected ? root.accent : root.popupFg
              foreground: root.popupFg
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          Text {
            textFormat: Text.PlainText
            text: root.headerSubtitle
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            elide: Text.ElideRight
          }
        }

        Column {
          id: statusBlock
          spacing: Style.space(2)
          anchors.verticalCenter: parent.verticalCenter

          Row {
            spacing: Style.space(5)
            anchors.right: parent.right

            Rectangle {
              width: Style.space(8)
              height: width
              radius: width / 2
              color: root.connected ? root.accent : (root.hasError ? root.urgent : root.dim)
              anchors.verticalCenter: parent.verticalCenter
            }

            Text {
              textFormat: Text.PlainText
              text: root.statusText
              color: root.statusColor
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              font.bold: root.connected
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          Text {
            visible: root.routeName !== ""
            textFormat: Text.PlainText
            text: root.routeName
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: Math.min(implicitWidth, Style.space(230))
            elide: Text.ElideRight
            horizontalAlignment: Text.AlignRight
            anchors.right: parent.right
          }
        }
      }

      // ---- notices and errors
      Column {
        id: banners
        anchors.top: topBar.bottom
        anchors.topMargin: Style.space(8)
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: Style.space(6)
        height: implicitHeight

        ErrorBanner {
          message: root.hasError ? strings.t(Model.errorKey(root.errorCode)) : ""
          detail: root.errorDetail
        }

        BorderSurface {
          visible: root.noticeText !== ""
          width: parent.width
          height: noticeRow.implicitHeight + Style.space(12)
          color: Style.selectedFillFor(root.popupFg, root.accent)
          borderSpec: Border.controlSpec("selected", root.accent, root.accent)
          radius: Style.cornerRadius

          Row {
            id: noticeRow
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(10)
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              text: "\u{F04C5}"
              color: root.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              anchors.verticalCenter: parent.verticalCenter
            }

            Text {
              textFormat: Text.PlainText
              text: root.noticeText
              color: root.popupFg
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              width: parent.width - parent.children[0].width - parent.spacing
              elide: Text.ElideRight
              anchors.verticalCenter: parent.verticalCenter
            }
          }
        }
      }

      // ---- sidebar + content
      Row {
        id: bodyRow
        anchors.top: banners.bottom
        anchors.topMargin: Style.space(10)
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: Style.space(11)

        // sidebar
        Item {
          id: sidebar
          width: Style.space(172)
          height: parent.height

          Column {
            id: navCol
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: Style.space(3)

            NavItem {
              text: strings.t("nav.dashboard")
              iconText: "\u{F0450}"
              selected: root.pageTab === "dashboard"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("dashboard")
            }

            NavItem {
              text: strings.t("nav.servers")
              iconText: "\u{F0BC4}"
              badge: String(root.profiles.length)
              selected: root.pageTab === "servers"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("servers")
            }

            NavItem {
              text: strings.t("nav.chain")
              iconText: "\u{F0192}"
              badge: root.chainActive ? "2" : ""
              selected: root.pageTab === "chain"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("chain")
            }

            NavItem {
              text: strings.t("nav.import")
              iconText: "\u{F0E2E}"
              selected: root.pageTab === "import"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("import")
            }

            NavItem {
              text: strings.t("nav.tools")
              iconText: "\u{F04C5}"
              selected: root.pageTab === "tools"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("tools")
            }

            NavItem {
              text: strings.t("nav.settings")
              iconText: "\u{F012C}"
              selected: root.pageTab === "settings"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("settings")
            }

            NavItem {
              text: strings.t("nav.logs")
              iconText: "\u{F0F4}"
              selected: root.pageTab === "logs"
              foreground: root.popupFg
              accent: root.accent
              onClicked: root.gotoTab("logs")
            }
          }

          // sidebar footer: live connection summary
          BorderSurface {
            anchors.bottom: parent.bottom
            anchors.left: parent.left
            anchors.right: parent.right
            height: sideFoot.implicitHeight + Style.space(20)
            padding: Style.space(10)
            color: root.connected ? Style.selectedFillFor(root.popupFg, root.accent)
              : Style.normalFillFor(root.popupFg, root.accent)
            borderSpec: Border.controlSpec(root.connected ? "selected" : "normal", root.popupFg, root.accent)
            radius: Style.cornerRadius

            Column {
              id: sideFoot
              x: Style.space(10)
              y: Style.space(10)
              width: parent.width - Style.space(20)
              spacing: Style.space(3)

              Row {
                width: parent.width
                spacing: Style.space(5)

                Rectangle {
                  width: Style.space(7)
                  height: width
                  radius: width / 2
                  color: root.connected ? root.accent : root.dim
                  anchors.verticalCenter: parent.verticalCenter
                }

                Text {
                  textFormat: Text.PlainText
                  text: root.connected ? strings.t("status.connected") : strings.t("status.disconnected")
                  color: root.connected ? root.popupFg : root.dim
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  font.bold: true
                  anchors.verticalCenter: parent.verticalCenter
                }
              }

              Text {
                textFormat: Text.PlainText
                text: root.connected ? root.connectedName : (root.routeName !== "" ? root.routeName : strings.t("dash.route_none"))
                color: root.dim
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                width: parent.width
                elide: Text.ElideRight
              }

              Text {
                textFormat: Text.PlainText
                text: root.engineInfo.installed
                  ? (root.engineInfo.version !== ""
                    ? "sing-box " + root.engineInfo.version.replace(/^sing-box\s+(version\s+)?/, "")
                    : "sing-box")
                  : strings.t("engine.not_installed")
                color: root.engineInfo.installed ? root.dim : root.urgent
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                width: parent.width
                elide: Text.ElideRight
              }
            }
          }
        }

        Rectangle {
          width: 1
          height: parent.height
          color: Style.normalBorderFor(root.popupFg, root.accent)
        }

        // content pane
        Item {
          width: parent.width - sidebar.width - 1 - 2 * parent.spacing
          height: parent.height

          Row {
            id: pageTitleRow
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: strings.t(root.tabTitleKey)
              color: root.popupFg
              font.family: Style.font.family
              font.pixelSize: Style.font.subtitle
              font.bold: true
              anchors.verticalCenter: parent.verticalCenter
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t(root.tabSubtitleKey)
              color: root.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width - parent.children[0].width - parent.spacing
              elide: Text.ElideRight
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          Item {
            id: pageHost
            anchors.top: pageTitleRow.bottom
            anchors.topMargin: Style.space(8)
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom

            PageDashboard {
              anchors.fill: parent
              visible: root.pageTab === "dashboard"
              controller: root
            }

            PageServers {
              anchors.fill: parent
              visible: root.pageTab === "servers"
              controller: root
            }

            PageChain {
              anchors.fill: parent
              visible: root.pageTab === "chain"
              controller: root
            }

            PageImport {
              anchors.fill: parent
              visible: root.pageTab === "import"
              controller: root
            }

            PageTools {
              anchors.fill: parent
              visible: root.pageTab === "tools"
              controller: root
            }

            PageSettings {
              id: settingsPage
              anchors.fill: parent
              visible: root.pageTab === "settings"
              controller: root
            }

            PageLogs {
              id: logsPage
              anchors.fill: parent
              visible: root.pageTab === "logs"
              controller: root
            }
          }
        }
      }
    }

    // ============================================================ editor view
    Item {
      id: editorView
      visible: root.page === "edit"
      anchors.fill: parent

      Item {
        id: editorHeader
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        height: editorHeaderRow.implicitHeight

        Row {
          id: editorHeaderRow
          width: parent.width
          spacing: Style.space(8)

          Button {
            id: editorBackButton
            text: strings.t("form.back")
            iconText: "\u{F004D}"
            bordered: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(4)
            onClicked: root.cancelEdit()
          }

          Text {
            textFormat: Text.PlainText
            text: profileForm.editing ? strings.t("form.title_edit") : strings.t("form.title_new")
            color: root.popupFg
            font.family: Style.font.family
            font.pixelSize: Style.font.subtitle
            font.bold: true
            width: parent.width - editorBackButton.width - parent.spacing
            elide: Text.ElideRight
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }

      Flickable {
        id: editFlick
        anchors.top: editorHeader.bottom
        anchors.topMargin: Style.space(10)
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: editorFooter.top
        anchors.bottomMargin: Style.space(10)
        contentWidth: width
        contentHeight: editorCol.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        interactive: contentHeight > height

        Column {
          id: editorCol
          width: editFlick.width
          spacing: Style.space(10)

          ErrorBanner {
            message: root.hasError ? strings.t(Model.errorKey(root.errorCode)) : ""
            detail: root.errorDetail
          }

          ProfileForm {
            id: profileForm
            width: parent.width
            busy: root.busy
            onSubmitted: function (profile) { root.submitProfile(profile) }
            onCancelled: root.cancelEdit()
          }
        }
      }

      Item {
        id: editorFooter
        anchors.bottom: parent.bottom
        anchors.left: parent.left
        anchors.right: parent.right
        height: editorFooterRow.implicitHeight

        Row {
          id: editorFooterRow
          width: parent.width
          spacing: Style.space(8)

          Button {
            width: (parent.width - parent.spacing) / 2
            text: strings.t("form.cancel")
            bordered: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(6)
            onClicked: root.cancelEdit()
          }

          Button {
            width: (parent.width - parent.spacing) / 2
            text: root.busyKind === "save-profile" ? strings.t("form.saving") : strings.t("form.save")
            iconText: root.busyKind === "save-profile" ? "\u{F0772}" : "\u{F012C}"
            iconSpinning: root.busyKind === "save-profile"
            selected: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(6)
            onClicked: {
              if (!root.busy) root.submitProfile(profileForm.buildProfile())
            }
          }
        }
      }
    }
  }

  // ---------------------------------------------------------------- processes

  Process {
    id: statusProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "status"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleStatusOutput(text)
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.statusStderr = (text || "").slice(0, 1000)
    }

    onExited: function (exitCode) {
      root.statusInFlight = false
      statusWatchdog.stop()
    }
  }

  Process {
    id: actionProc
    command: []
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.actionStdout = (text || "").slice(0, 262144)
        root.actionStreamDone = true
        root.maybeFinishAction()
      }
    }

    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.actionStderr = (text || "").slice(0, 2000)
    }

    onExited: function (exitCode) {
      root.actionExitDone = true
      root.maybeFinishAction()
    }
  }

  Process {
    id: resumeProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "resume"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var result = Model.parsePayload(text)
        if (result.ok) root.applyStatus(result)
        else {
          root.actionError = result.error
          root.actionDetail = result.detail
        }
      }
    }

    onExited: function (exitCode) {
      root.resumeInFlight = false
      resumeWatchdog.stop()
    }
  }

  Process {
    id: testProc
    property string currentId: ""
    property bool resultReceived: false
    command: []
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleTestOutput(text)
    }

    onExited: function (exitCode) {
      var finishedId = testProc.currentId
      testProc.currentId = ""
      testWatchdog.stop()
      if (finishedId !== "" && !testProc.resultReceived && root.latencies[finishedId] === undefined)
        root.setLatency(finishedId, { error: "test_failed" })
      if (root.testingId === finishedId) root.testingId = ""
      if (root.testQueue && root.testQueue.length > 0) root.startNextTest()
      else if (root.testingId === "") root.pingingAll = false
    }
  }

  Process {
    id: exitIpProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "exit-ip"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleExitOutput(text)
    }

    onExited: function (exitCode) {
      root.exitInfoLoading = false
      exitIpWatchdog.stop()
    }
  }

  Process {
    id: checkProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "check"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleHealthOutput(text)
    }

    onExited: function (exitCode) {
      root.healthChecking = false
      checkWatchdog.stop()
    }
  }

  Process {
    id: trafficProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "traffic-stream"]
    running: false

    stdout: SplitParser {
      onRead: function (data) { root.handleTrafficLine(data) }
    }

    onExited: function (exitCode) {
      if (root.connected) trafficRestartTimer.restart()
    }
  }

  Process {
    id: connectionsProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "connections"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleConnectionsOutput(text)
    }

    onExited: function (exitCode) {
      root.connectionsLoading = false
      connectionsWatchdog.stop()
    }
  }

  Process {
    id: speedProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "speed-test"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleSpeedOutput(text)
    }

    onExited: function (exitCode) {
      root.speedTesting = false
      speedWatchdog.stop()
    }
  }

  Process {
    id: diagnosticsProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "diagnostics"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleDiagnosticsOutput(text)
    }

    onExited: function (exitCode) {
      root.diagnosticsLoading = false
      diagnosticsWatchdog.stop()
    }
  }

  Process {
    id: logsProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "logs"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleLogsOutput(text)
    }

    onExited: function (exitCode) {
      root.logsLoading = false
      logsWatchdog.stop()
    }
  }

  Process {
    id: backupExportProc
    command: [root.pythonPath, "-E", "-s", root.scriptPath, "backup-export"]
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleBackupExportOutput(text)
    }

    onExited: function (exitCode) {
      root.backupExporting = false
      backupExportWatchdog.stop()
    }
  }

  Process {
    id: backupImportProc
    property string pendingText: ""
    command: []
    running: false
    stdinEnabled: true

    onStarted: {
      if (backupImportProc.pendingText !== "") {
        backupImportProc.write(backupImportProc.pendingText + "\n")
        backupImportProc.pendingText = ""
      }
    }

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleBackupImportOutput(text)
    }

    onExited: function (exitCode) {
      root.backupImporting = false
      backupImportWatchdog.stop()
    }
  }

  // ---------------------------------------------------------------- timers

  Timer {
    id: pollTimer
    interval: root.popupOpen ? 3000 : 5000
    repeat: true
    running: root.popupOpen || root.connected
    onTriggered: {
      if (root.busy || root.resumeInFlight) return
      root.refreshStatus()
    }
  }

  Timer {
    id: uptimeTimer
    interval: 1000
    repeat: true
    running: root.connected
    onTriggered: root.nowMs = Date.now()
  }

  Timer {
    id: autoRotateTimer
    interval: Math.max(1, Number(root.appSettings.rotate_minutes || 0)) * 60000
    repeat: true
    running: root.connected && Number(root.appSettings.rotate_minutes || 0) > 0
    onTriggered: {
      if (!root.connected || root.busy) return
      root.changeIp()
    }
  }

  Timer {
    id: healthTimer
    interval: 45000
    repeat: true
    running: root.connected
    onTriggered: {
      if (root.connected && !root.busy && !root.healthChecking) root.checkHealth()
    }
  }

  Timer {
    id: exitInfoTimer
    interval: 25000
    repeat: true
    running: root.connected && root.popupOpen
    onTriggered: {
      if (root.connected && !root.exitInfoLoading) root.fetchExitInfo()
    }
  }

  Timer {
    id: connectionsTimer
    interval: 3000
    repeat: true
    running: root.connected && root.popupOpen
    onTriggered: {
      if (root.connected && root.popupOpen) root.fetchConnections()
    }
  }

  Timer {
    id: trafficRestartTimer
    interval: 2500
    repeat: false
    onTriggered: {
      if (root.connected && !trafficProc.running) root.startTrafficStream()
    }
  }

  Timer {
    id: autoReconnectTimer
    interval: 3000
    repeat: false
    onTriggered: {
      if (root.connected || root.busy || root.resumeInFlight) return
      if (!root.appSettings.auto_reconnect || root.activeProfileId === "") return
      if (root.runState.error !== "engine_exited") return
      root.runAction("connect", ["up", "{}"], 25000, "")
    }
  }

  Timer {
    id: noticeTimer
    interval: 6000
    repeat: false
    onTriggered: {
      root.notice = ""
      root.noticeArgs = []
    }
  }

  Timer {
    id: exitIpWatchdog
    interval: 15000
    repeat: false
    onTriggered: {
      if (exitIpProc.running) exitIpProc.signal(9)
      root.exitInfoLoading = false
    }
  }

  Timer {
    id: checkWatchdog
    interval: 12000
    repeat: false
    onTriggered: {
      if (checkProc.running) checkProc.signal(9)
      root.healthChecking = false
    }
  }

  Timer {
    id: statusWatchdog
    interval: 15000
    repeat: false
    onTriggered: {
      if (statusProc.running) statusProc.signal(9)
      root.statusInFlight = false
    }
  }

  Timer {
    id: actionWatchdog
    interval: 20000
    repeat: false
    onTriggered: {
      if (!root.busy) return
      if (actionProc.running) actionProc.signal(15)
      root.busy = false
      root.busyKind = ""
      root.actionKind = ""
      root.pendingNotice = ""
      root.actionError = "timeout"
      root.actionDetail = ""
    }
  }

  Timer {
    id: resumeWatchdog
    interval: 25000
    repeat: false
    onTriggered: {
      if (!root.resumeInFlight) return
      if (resumeProc.running) resumeProc.signal(15)
      root.resumeInFlight = false
      root.actionError = "timeout"
      root.actionDetail = ""
    }
  }

  Timer {
    id: testWatchdog
    interval: 14000
    repeat: false
    onTriggered: {
      if (testProc.running) testProc.signal(9)
      testProc.resultReceived = true
      if (root.testingId !== "") root.setLatency(root.testingId, { error: "timeout" })
      root.testingId = ""
      root.testTargetId = ""
      testProc.currentId = ""
      if (root.testQueue && root.testQueue.length > 0) root.startNextTest()
      else root.pingingAll = false
    }
  }

  Timer {
    id: connectionsWatchdog
    interval: 10000
    repeat: false
    onTriggered: {
      if (connectionsProc.running) connectionsProc.signal(9)
      root.connectionsLoading = false
    }
  }

  Timer {
    id: speedWatchdog
    interval: 22000
    repeat: false
    onTriggered: {
      if (speedProc.running) speedProc.signal(9)
      root.speedTesting = false
      if (root.speedError === "") root.speedError = "timeout"
    }
  }

  Timer {
    id: diagnosticsWatchdog
    interval: 12000
    repeat: false
    onTriggered: {
      if (diagnosticsProc.running) diagnosticsProc.signal(9)
      root.diagnosticsLoading = false
    }
  }

  Timer {
    id: logsWatchdog
    interval: 10000
    repeat: false
    onTriggered: {
      if (logsProc.running) logsProc.signal(9)
      root.logsLoading = false
    }
  }

  Timer {
    id: backupExportWatchdog
    interval: 12000
    repeat: false
    onTriggered: {
      if (backupExportProc.running) backupExportProc.signal(9)
      root.backupExporting = false
      root.actionError = "timeout"
      root.actionDetail = ""
    }
  }

  Timer {
    id: backupImportWatchdog
    interval: 20000
    repeat: false
    onTriggered: {
      if (backupImportProc.running) backupImportProc.signal(9)
      root.backupImporting = false
      root.actionError = "timeout"
      root.actionDetail = ""
    }
  }
}
