import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// OmaProxy — a VLESS/VMess/Trojan/Shadowsocks/Hysteria2 client for the bar.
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

  // ---- view state
  property bool popupOpen: false
  property var appConfig: Model.normalizeConfig(null)
  property var runState: Model.normalizeRuntime(null)
  property var engineInfo: Model.normalizeEngine(null)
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
  property string page: "main"
  property bool showSettings: false
  property string deleteConfirmId: ""
  property string testingId: ""
  property string testTargetId: ""
  property var latencies: ({})
  property bool portDirty: false
  property string statusStderr: ""
  property bool statusInFlight: false
  property bool resumeInFlight: false
  property bool actionStreamDone: false
  property bool actionExitDone: false
  property string actionStdout: ""
  property string actionStderr: ""
  property string searchQuery: ""
  property int noticeCount: -1
  property var exitInfo: ({})
  property bool exitInfoLoading: false
  property bool healthChecking: false
  property bool healthChecked: false
  property bool healthHealthy: false
  property string healthDetail: ""
  property real lastHealthAt: 0
  property real lastAutoRotateAt: 0
  property double nowMs: Date.now()
  property var testQueue: []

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
  readonly property string routeMode: root.appSettings.mode === "proxy" ? "proxy" : "tun"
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
  readonly property var filteredProfiles: Model.filterProfiles(root.profiles, root.searchQuery)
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
  readonly property color healthColor: (root.healthChecking || !root.healthChecked) ? root.dim : (root.healthHealthy ? root.accent : root.urgent)
  readonly property var rotateOptions: [
    { value: "0", label: strings.t("settings.rotate_off") },
    { value: "5", label: strings.t("settings.rotate_minutes").arg(5) },
    { value: "15", label: strings.t("settings.rotate_minutes").arg(15) },
    { value: "30", label: strings.t("settings.rotate_minutes").arg(30) },
    { value: "60", label: strings.t("settings.rotate_minutes").arg(60) },
    { value: "120", label: strings.t("settings.rotate_minutes").arg(120) }
  ]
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
  readonly property string errorCode: root.actionError !== "" ? root.actionError : root.runState.error
  readonly property string errorDetail: root.actionError !== "" ? root.actionDetail : root.runState.error_detail
  readonly property bool hasError: root.errorCode !== ""
  readonly property bool needsInstall: !root.engineInfo.installed
  readonly property bool needsCap: root.engineInfo.installed && !root.engineInfo.tun_capable
  readonly property bool engineNeedsSetup: root.needsInstall || (root.routeMode === "tun" && root.needsCap)

  readonly property string modeLabel: root.routeMode === "proxy" ? strings.t("mode.proxy_short") : strings.t("mode.tun_short")
  readonly property string connectedModeLabel: root.runState.mode === "proxy" ? strings.t("mode.proxy_short") : strings.t("mode.tun_short")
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
    ? (root.runState.mode === "proxy" ? Model.GLYPHS.proxy : Model.GLYPHS.tun)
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

  // Height the editor wants when unconstrained. The popup adds its own padding.
  readonly property real editDesiredHeight: editorHeader.height + editorFooter.height
    + profileForm.implicitHeight + Style.space(20)

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  function close() {
    root.popupOpen = false
  }

  // ---------------------------------------------------------------- backend

  function applyStatus(result) {
    root.appConfig = result.config
    root.runState = result.runtime
    root.engineInfo = result.engine
    root.logTail = result.log_tail || ""
    root.statusLoaded = true
    if (!result.runtime.running) {
      if (root.exitInfo && root.exitInfo.ip) root.exitInfo = ({})
      root.healthChecked = false
      root.healthDetail = ""
    }
    if (!root.portDirty) portSettingField.text = String(result.config.settings.port)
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

    root.appConfig = result.config
    root.runState = result.runtime
    root.engineInfo = result.engine
    root.logTail = result.log_tail || ""
    root.statusLoaded = true
    root.actionError = ""
    root.actionDetail = ""
    if (!root.portDirty) portSettingField.text = String(result.config.settings.port)
    if (!result.runtime.running) {
      if (root.exitInfo && root.exitInfo.ip) root.exitInfo = ({})
      root.healthChecked = false
      root.healthDetail = ""
    }

    // Start/check failures arrive as a valid payload with runtime.error.
    if (result.runtime.error !== "") return

    root.noticeCount = -1
    if (kind === "import-sub") {
      var addedCount = typeof result.added_count === "number" ? result.added_count : 0
      if (addedCount > 0) {
        root.notice = "notice.sub_added"
        root.noticeCount = addedCount
        subField.text = ""
      } else {
        root.notice = "notice.sub_none"
        root.noticeCount = -1
      }
      root.pruneLatencies()
    } else if (kind === "export-link") {
      if (typeof result.link === "string" && result.link !== "") {
        try { Quickshell.clipboardText = result.link } catch (e) { }
        root.notice = "notice.link_copied"
      }
    } else if (noticeKey !== "") {
      root.notice = noticeKey
    }

    if (kind === "add-link") {
      linkField.text = ""
      root.pruneLatencies()
    } else if (kind === "save-profile") {
      root.page = "main"
    } else if (kind === "delete-profile") {
      root.deleteConfirmId = ""
      root.pruneLatencies()
    } else if (kind === "settings") {
      root.portDirty = false
      portSettingField.text = String(result.config.settings.port)
    } else if (kind === "connect" || kind === "disconnect" || kind === "mode" || kind === "select"
               || kind === "proxy-connect" || kind === "ip-change"
               || kind === "clipboard-connect" || kind === "clipboard-chain") {
      root.deleteConfirmId = ""
      if (result.runtime.running) {
        root.nowMs = Date.now()
        root.healthChecked = true
        root.healthHealthy = true
        root.healthDetail = ""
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
    if (!root.testQueue || root.testQueue.length === 0) return
    var remaining = root.testQueue.slice(0)
    var id = remaining.shift()
    root.testQueue = remaining
    if (typeof id !== "string" || id === "") {
      root.startNextTest()
      return
    }
    root.testingId = id
    root.testTargetId = id
    testProc.command = [root.pythonPath, "-E", "-s", root.scriptPath, "test", id]
    testProc.running = true
    testWatchdog.restart()
  }

  function testProfile(id) {
    if (root.testAllBusy || root.testingId !== "" || testProc.running || typeof id !== "string" || id === "") return
    root.testQueue = [id]
    root.startNextTest()
  }

  function testAllProfiles() {
    if (root.testAllBusy || root.testingId !== "" || testProc.running) return
    var ids = []
    for (var i = 0; i < root.profiles.length; i++) ids.push(root.profiles[i].id)
    if (ids.length === 0) return
    root.testQueue = ids
    root.startNextTest()
  }

  function handleTestOutput(text) {
    var raw = null
    try {
      raw = JSON.parse((text || "").slice(0, 65536))
    } catch (e) {
      raw = null
    }
    var id = root.testTargetId
    if (!id) return
    if (raw && raw.ok === true) {
      var ms = Number(raw.latency_ms)
      if (!isFinite(ms) || ms < 0) ms = 0
      root.setLatency(id, { ms: Math.round(ms) })
    } else {
      var code = raw && typeof raw.error === "string" ? raw.error.slice(0, 64) : "test_failed"
      root.setLatency(id, { error: code })
    }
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
    root.runAction("ip-change", ["rotate"], 30000, "notice.ip_changed")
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

  function addSubscription() {
    if (root.busy) return
    var url = subField.text.trim()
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
    root.runAction("settings", ["settings", JSON.stringify({ rotate_minutes: minutes })], 10000, "")
  }

  function setAutoFailover(value) {
    if (root.busy) return
    root.runAction("settings", ["settings", JSON.stringify({ auto_failover: value === true })], 10000, "")
  }

  function setMode(value) {
    if (root.busy || (value !== "tun" && value !== "proxy") || value === root.routeMode) return
    if (root.connected) root.runAction("mode", ["up", JSON.stringify({ mode: value })], 25000, "")
    else root.runAction("settings", ["settings", JSON.stringify({ mode: value })], 10000, "")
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

  function addLink() {
    if (root.busy) return
    var uri = linkField.text.trim()
    if (uri === "") return
    root.runAction("add-link", ["add-link", uri], 12000, "notice.added")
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

  function setAutoConnect(value) {
    if (root.busy) return
    root.runAction("settings", ["settings", JSON.stringify({ auto_connect: value === true })], 10000, "")
  }

  function applyPort() {
    if (root.busy) return
    var raw = portSettingField.text.trim()
    if (raw === "") return
    if (raw === String(root.appSettings.port)) {
      root.portDirty = false
      return
    }
    root.runAction("settings", ["settings", JSON.stringify({ port: raw })], 10000, "settings.port_applied")
  }

  function installEngine() {
    if (root.busy) return
    root.runAction("setup-install", ["setup-install"], 600000, "notice.installed")
  }

  function grantTun() {
    if (root.busy) return
    root.runAction("setup-cap", ["setup-cap"], 180000, "notice.cap_granted")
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

  onPopupOpenChanged: {
    if (popupOpen) {
      root.page = "main"
      root.deleteConfirmId = ""
      root.notice = ""
      root.noticeCount = -1
      root.searchQuery = ""
      if (typeof searchField !== "undefined") searchField.text = ""
      root.portDirty = false
      portSettingField.text = String(root.appSettings.port)
      root.refreshStatus()
      if (root.connected) {
        root.fetchExitInfo()
        if (Date.now() - root.lastHealthAt > 30000) root.checkHealth()
      }
    }
  }

  onNoticeChanged: {
    if (root.notice === "") root.noticeCount = -1
  }

  onConnectedChanged: {
    if (root.connected) {
      root.nowMs = Date.now()
      root.fetchExitInfo()
    } else {
      root.exitInfo = ({})
      root.healthChecked = false
      root.healthChecking = false
      root.healthDetail = ""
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

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(420))
    contentHeight: popup.fittedContentHeight(root.page === "edit" ? root.editDesiredHeight : mainColumn.implicitHeight, Style.space(680))

    // ---- main page
    Flickable {
      id: mainFlick
      visible: root.page === "main"
      anchors.fill: parent
      contentWidth: width
      contentHeight: mainColumn.implicitHeight
      clip: true
      boundsBehavior: Flickable.StopAtBounds
      interactive: contentHeight > height

      Column {
        id: mainColumn
        width: mainFlick.width
        spacing: Style.space(12)

        // Connection overview card
        BorderSurface {
          width: parent.width
          height: heroCol.implicitHeight + Style.space(24)
          color: root.connected ? Style.selectedFillFor(root.popupFg, root.accent)
            : Style.normalFillFor(root.popupFg, root.accent)
          borderSpec: Border.controlSpec("normal", root.connected ? root.accent : root.popupFg, root.accent)
          radius: Style.cornerRadius

          Column {
            id: heroCol
            x: Style.space(12)
            width: parent.width - Style.space(24)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(10)

            Row {
              width: parent.width
              spacing: Style.space(8)

              Text {
                id: headerGlyph
                textFormat: Text.PlainText
                text: root.headerGlyph
                color: root.connected ? root.accent : (root.hasError ? root.urgent : root.dim)
                font.family: Style.font.family
                font.pixelSize: Style.font.iconLarge
                anchors.verticalCenter: parent.verticalCenter
              }

              Column {
                width: parent.width - headerGlyph.width - statusChip.width - 2 * parent.spacing
                spacing: Style.space(1)

                Text {
                  textFormat: Text.PlainText
                  text: strings.t("app.name")
                  color: root.popupFg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.title
                  font.bold: true
                  width: parent.width
                  elide: Text.ElideRight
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

              Text {
                id: statusChip
                textFormat: Text.PlainText
                text: root.statusText
                color: root.statusColor
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
                font.bold: root.connected
                anchors.verticalCenter: parent.verticalCenter
              }
            }

            // Live exit details while the tunnel is up.
            Row {
              visible: root.connected
              width: parent.width
              spacing: Style.space(10)

              Column {
                width: (parent.width - 2 * parent.spacing) * 0.33
                spacing: Style.space(2)

                FormLabel { text: strings.t("stats.exit_ip"); width: parent.width }

                Row {
                  width: parent.width
                  spacing: Style.space(2)

                  Text {
                    textFormat: Text.PlainText
                    text: root.exitInfoLoading ? "\u2026" : root.exitIpLabel
                    color: root.popupFg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.body
                    font.bold: true
                    width: parent.width - refreshIpButton.width - parent.spacing
                    elide: Text.ElideRight
                    anchors.verticalCenter: parent.verticalCenter
                  }

                  Button {
                    id: refreshIpButton
                    iconText: root.exitInfoLoading ? "\u{F0772}" : "\u{F0450}"
                    iconSpinning: root.exitInfoLoading
                    tooltipText: strings.t("stats.refresh")
                    foreground: root.popupFg
                    accent: root.accent
                    fontSize: Style.font.caption
                    iconSize: Style.font.caption
                    horizontalPadding: Style.space(3)
                    verticalPadding: Style.space(2)
                    onClicked: root.fetchExitInfo()
                  }
                }
              }

              Column {
                width: (parent.width - 2 * parent.spacing) * 0.40
                spacing: Style.space(2)

                FormLabel { text: strings.t("stats.location"); width: parent.width }

                Text {
                  textFormat: Text.PlainText
                  text: root.exitLocationLabel
                  color: root.popupFg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.body
                  width: parent.width
                  elide: Text.ElideRight
                }

                Text {
                  visible: root.exitIspLabel !== ""
                  textFormat: Text.PlainText
                  text: root.exitIspLabel
                  color: root.dim
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: parent.width
                  elide: Text.ElideRight
                }
              }

              Column {
                width: (parent.width - 2 * parent.spacing) * 0.27
                spacing: Style.space(2)

                FormLabel { text: strings.t("stats.uptime"); width: parent.width }

                Text {
                  textFormat: Text.PlainText
                  text: root.uptimeText
                  color: root.popupFg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.body
                  width: parent.width
                  elide: Text.ElideRight
                }

                Row {
                  width: parent.width
                  spacing: Style.space(2)

                  Text {
                    visible: root.healthLabel !== ""
                    textFormat: Text.PlainText
                    text: root.healthLabel
                    color: root.healthColor
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    width: parent.width - healthButton.width - parent.spacing
                    elide: Text.ElideRight
                    anchors.verticalCenter: parent.verticalCenter
                  }

                  Button {
                    id: healthButton
                    iconText: root.healthChecking ? "\u{F0772}" : "\u{F04C5}"
                    iconSpinning: root.healthChecking
                    tooltipText: strings.t("health.check")
                    foreground: root.healthColor
                    accent: root.accent
                    fontSize: Style.font.caption
                    iconSize: Style.font.caption
                    horizontalPadding: Style.space(3)
                    verticalPadding: Style.space(2)
                    onClicked: root.checkHealth()
                  }
                }
              }
            }
          }
        }

        ErrorBanner {
          message: root.hasError ? strings.t(Model.errorKey(root.errorCode)) : ""
          detail: root.errorDetail
        }

        // Connect button and routing mode
        Column {
          width: parent.width
          spacing: Style.space(8)

          Button {
            width: parent.width
            text: root.toggleLabel
            iconText: root.toggleIcon
            iconSpinning: root.toggleBusy
            iconSize: Style.font.iconLarge
            fontSize: Style.font.subtitle
            horizontalPadding: Style.space(12)
            verticalPadding: Style.space(8)
            selected: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            onClicked: root.toggleConnection()
          }

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              width: (parent.width - parent.spacing) / 2
              text: strings.t("mode.tun")
              iconText: Model.GLYPHS.tun
              selected: root.routeMode === "tun"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: root.setMode("tun")
            }

            Button {
              width: (parent.width - parent.spacing) / 2
              text: strings.t("mode.proxy")
              iconText: Model.GLYPHS.proxy
              selected: root.routeMode === "proxy"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: root.setMode("proxy")
            }
          }

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              width: (parent.width - parent.spacing) / 2
              text: root.busyKind === "proxy-connect" ? strings.t("connect.connecting") : strings.t("action.proxy_connect")
              iconText: root.busyKind === "proxy-connect" ? "\u{F0772}" : Model.GLYPHS.proxy
              iconSpinning: root.busyKind === "proxy-connect"
              selected: root.connected && root.runState.mode === "proxy"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: root.connectProxy()
            }

            Button {
              width: (parent.width - parent.spacing) / 2
              text: root.busyKind === "ip-change" ? strings.t("action.ip_changing") : strings.t("action.ip_change")
              iconText: root.busyKind === "ip-change" ? "\u{F0772}" : "\u{F0450}"
              iconSpinning: root.busyKind === "ip-change"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: root.changeIp()
            }
          }

          Text {
            textFormat: Text.PlainText
            text: root.routeMode === "proxy" ? strings.t("mode.proxy_desc") : strings.t("mode.tun_desc")
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }
        }

        // Two-hop chain: the selected server is the first hop, this dropdown
        // picks the second hop (the exit). TUN and proxy modes both chain.
        BorderSurface {
          visible: root.profiles.length >= 1
          width: parent.width
          height: chainCol.implicitHeight + Style.space(20)
          color: Style.normalFillFor(root.popupFg, root.accent)
          borderSpec: Border.controlSpec("normal", root.popupFg, root.accent)
          radius: Style.cornerRadius

          Column {
            id: chainCol
            x: Style.space(10)
            width: parent.width - Style.space(20)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(6)

            Row {
              width: parent.width
              spacing: Style.space(6)

              Text {
                id: chainIcon
                textFormat: Text.PlainText
                text: "\u{F0339}"
                color: root.chainActive ? root.accent : root.popupFg
                font.family: Style.font.family
                font.pixelSize: Style.font.body
                anchors.verticalCenter: parent.verticalCenter
              }

              Text {
                textFormat: Text.PlainText
                text: strings.t("chain.title")
                color: root.popupFg
                font.family: Style.font.family
                font.pixelSize: Style.font.body
                font.bold: true
                width: parent.width - chainIcon.width - parent.spacing
                elide: Text.ElideRight
                anchors.verticalCenter: parent.verticalCenter
              }
            }

            FormLabel {
              text: strings.t("chain.second")
              width: parent.width
            }

            BoundDropdown {
              width: parent.width
              showLabel: false
              modelValue: root.chainProfileId
              options: root.chainOptions
              foreground: root.popupFg
              background: Commons.Color.popups.background
              popupBorder: Commons.Color.popups.border
              accent: root.accent
              fontFamily: Style.font.family
              onChanged: function (value) { root.setChain(value) }
            }

            Button {
              width: parent.width
              text: root.busyKind === "clipboard-chain" ? strings.t("status.working") : strings.t("chain.clipboard")
              iconText: root.busyKind === "clipboard-chain" ? "\u{F0772}" : "\u{F0192}"
              iconSpinning: root.busyKind === "clipboard-chain"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              tooltipText: strings.t("chain.clipboard_tip")
              onClicked: root.chainFromClipboard()
            }

            Text {
              textFormat: Text.PlainText
              text: root.chainActive
                ? strings.t("chain.active_desc").arg(root.activeProfile.name).arg(root.chainProfile.name)
                : strings.t("chain.desc")
              color: root.chainActive ? root.accent : root.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }
          }
        }

        // One-time engine setup (install or TUN capability)
        BorderSurface {
          visible: root.engineNeedsSetup
          width: parent.width
          height: setupCol.implicitHeight + Style.space(20)
          color: Style.normalFillFor(root.popupFg, root.accent)
          borderSpec: Border.controlSpec("normal", root.popupFg, root.accent)
          radius: Style.cornerRadius

          Column {
            id: setupCol
            x: Style.space(10)
            width: parent.width - Style.space(20)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              text: strings.t("setup.title")
              color: root.popupFg
              font.family: Style.font.family
              font.pixelSize: Style.font.body
              font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              text: root.needsInstall ? strings.t("setup.engine_missing") : strings.t("setup.cap_missing")
              color: root.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }

            Button {
              visible: root.needsInstall
              text: root.busyKind === "setup-install" ? strings.t("setup.installing") : strings.t("setup.install")
              iconText: root.busyKind === "setup-install" ? "\u{F0772}" : ""
              iconSpinning: root.busyKind === "setup-install"
              selected: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(5)
              onClicked: root.installEngine()
            }

            Button {
              visible: root.needsCap && !root.needsInstall
              text: root.busyKind === "setup-cap" ? strings.t("setup.granting") : strings.t("setup.grant")
              iconText: root.busyKind === "setup-cap" ? "\u{F0772}" : "\u{F0BC4}"
              iconSpinning: root.busyKind === "setup-cap"
              selected: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(5)
              onClicked: root.grantTun()
            }
          }
        }

        Text {
          visible: root.notice !== ""
          textFormat: Text.PlainText
          text: root.notice !== ""
            ? (root.noticeCount >= 0 ? strings.t(root.notice).arg(root.noticeCount) : strings.t(root.notice))
            : ""
          color: root.accent
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          width: parent.width
          wrapMode: Text.WordWrap
        }

        // Servers header
        Row {
          width: parent.width
          spacing: Style.space(6)

          Item {
            width: parent.width - testAllButton.width - manualButton.width - 2 * parent.spacing
            height: manualButton.implicitHeight

            Row {
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(6)

              Text {
                id: serversTitle
                textFormat: Text.PlainText
                text: strings.t("servers.title")
                color: root.popupFg
                font.family: Style.font.family
                font.pixelSize: Style.font.subtitle
                font.bold: true
              }

              Text {
                textFormat: Text.PlainText
                text: root.profiles.length > 0
                  ? strings.tn("servers.count", root.profiles.length).arg(Commons.I18n.formatNumber(root.profiles.length))
                  : ""
                color: root.dim
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                anchors.verticalCenter: serversTitle.verticalCenter
              }
            }
          }

          Button {
            id: testAllButton
            iconText: root.testAllBusy ? "\u{F0772}" : "\u{F04C5}"
            iconSpinning: root.testAllBusy
            tooltipText: strings.t("servers.test_all")
            bordered: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(5)
            onClicked: root.testAllProfiles()
          }

          Button {
            id: manualButton
            text: strings.t("servers.add_manual")
            iconText: "\u{F0415}"
            bordered: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(5)
            onClicked: root.openNewProfile()
          }
        }

        // Search / filter servers
        Row {
          visible: root.profiles.length >= 2
          width: parent.width
          spacing: Style.space(6)

          TextField {
            id: searchField
            width: parent.width - (clearSearchButton.visible ? clearSearchButton.width + parent.spacing : 0)
            foreground: root.popupFg
            accent: root.accent
            placeholderText: strings.t("servers.search")
            maximumLength: 64
            onTextEdited: root.searchQuery = text
          }

          Button {
            id: clearSearchButton
            visible: root.searching
            text: strings.t("servers.clear_search")
            bordered: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(5)
            onClicked: {
              searchField.text = ""
              root.searchQuery = ""
            }
          }
        }

        // Empty state
        BorderSurface {
          visible: root.profiles.length === 0
          width: parent.width
          height: emptyCol.implicitHeight + Style.space(24)
          color: Style.normalFillFor(root.popupFg, root.accent)
          borderSpec: Border.controlSpec("normal", root.popupFg, root.accent)
          radius: Style.cornerRadius

          Column {
            id: emptyCol
            x: Style.space(12)
            width: parent.width - Style.space(24)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(4)

            Text {
              textFormat: Text.PlainText
              text: strings.t("servers.empty_title")
              color: root.popupFg
              font.family: Style.font.family
              font.pixelSize: Style.font.body
              font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t("servers.empty_body")
              color: root.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }
          }
        }

        // No search results
        BorderSurface {
          visible: root.profiles.length > 0 && root.filteredProfiles.length === 0
          width: parent.width
          height: noMatchText.implicitHeight + Style.space(20)
          color: Style.normalFillFor(root.popupFg, root.accent)
          borderSpec: Border.controlSpec("normal", root.popupFg, root.accent)
          radius: Style.cornerRadius

          Text {
            id: noMatchText
            x: Style.space(12)
            width: parent.width - Style.space(24)
            anchors.verticalCenter: parent.verticalCenter
            textFormat: Text.PlainText
            text: strings.t("servers.no_match")
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }
        }

        // Server rows
        Repeater {
          model: root.filteredProfiles

          delegate: Column {
            id: rowWrap
            required property var modelData
            readonly property string profId: modelData.id
            readonly property bool isActive: modelData.id === root.activeProfileId
            readonly property bool isChain: root.chainActive && modelData.id === root.chainProfileId
            readonly property bool isConnected: root.connected
              && (root.runState.profile_id === modelData.id || root.runState.chain_profile_id === modelData.id)

            width: parent ? parent.width : 0
            spacing: Style.space(4)

            BorderSurface {
              width: parent.width
              height: rowContent.height + Style.space(12)
              color: rowMouse.containsMouse ? Style.hoverFillFor(root.popupFg, root.accent)
                : rowWrap.isConnected ? Style.selectedFillFor(root.popupFg, root.accent)
                : rowWrap.isActive || rowWrap.isChain ? Style.normalFillFor(root.popupFg, root.accent)
                : "transparent"
              borderSpec: (rowWrap.isActive || rowWrap.isChain || rowMouse.containsMouse)
                ? Border.controlSpec("normal", root.popupFg, root.accent)
                : Border.none()
              radius: Style.cornerRadius

              MouseArea {
                id: rowMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: root.selectProfile(rowWrap.profId)
              }

              Item {
                id: rowContent
                anchors.left: parent.left
                anchors.leftMargin: Style.space(10)
                anchors.right: parent.right
                anchors.rightMargin: Style.space(6)
                anchors.verticalCenter: parent.verticalCenter
                height: implicitHeight
                implicitHeight: Math.max(textCol.implicitHeight, rowButtons.implicitHeight, Style.space(30))

                Rectangle {
                  id: rowDot
                  width: Style.space(8)
                  height: width
                  radius: width / 2
                  anchors.verticalCenter: parent.verticalCenter
                  color: rowWrap.isConnected ? root.accent : (rowWrap.isActive || rowWrap.isChain ? root.dim : "transparent")
                  border.color: rowWrap.isActive || rowWrap.isChain || rowWrap.isConnected ? root.accent : root.dim
                  border.width: 1
                }

                Column {
                  id: textCol
                  anchors.left: rowDot.right
                  anchors.leftMargin: Style.space(8)
                  anchors.right: rowButtons.left
                  anchors.rightMargin: Style.space(4)
                  anchors.verticalCenter: parent.verticalCenter
                  spacing: Style.space(1)

                  Text {
                    textFormat: Text.PlainText
                    text: rowWrap.modelData.name
                    color: root.popupFg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.body
                    font.bold: rowWrap.isActive || rowWrap.isChain
                    width: parent.width
                    elide: Text.ElideRight
                  }

                  Text {
                    textFormat: Text.PlainText
                    text: {
                      var parts = [Model.profileSubtitle(rowWrap.modelData)]
                      if (root.chainActive) {
                        if (rowWrap.isChain) parts.push(strings.t("chain.second_tag"))
                        else if (rowWrap.isActive) parts.push(strings.t("chain.first_tag"))
                      }
                      if (rowWrap.isConnected) parts.push(strings.t("servers.connected"))
                      return parts.join(" \u00B7 ")
                    }
                    color: rowWrap.isConnected ? root.accent : root.dim
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    width: parent.width
                    elide: Text.ElideRight
                  }
                }

                Row {
                  id: rowButtons
                  anchors.right: parent.right
                  anchors.verticalCenter: parent.verticalCenter
                  spacing: Style.space(2)

                  Button {
                    text: rowWrap.modelData.favorite === true ? "\u2605" : "\u2606"
                    tooltipText: rowWrap.modelData.favorite === true
                      ? strings.t("servers.unfavorite").arg(rowWrap.modelData.name)
                      : strings.t("servers.favorite").arg(rowWrap.modelData.name)
                    foreground: rowWrap.modelData.favorite === true ? root.accent : root.dim
                    accent: root.accent
                    fontSize: Style.font.body
                    iconSize: Style.font.body
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(4)
                    onClicked: root.toggleFavorite(rowWrap.profId)
                  }

                  Button {
                    text: root.latencyLabel(rowWrap.profId)
                    iconText: root.testingId === rowWrap.profId ? "\u{F0772}" : "\u{F04C5}"
                    iconSpinning: root.testingId === rowWrap.profId
                    tooltipText: strings.t("servers.test")
                    foreground: root.latencyColor(rowWrap.profId)
                    accent: root.accent
                    fontSize: Style.font.caption
                    iconSize: Style.font.caption
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(4)
                    onClicked: root.testProfile(rowWrap.profId)
                  }

                  Button {
                    iconText: "\u{F0192}"
                    tooltipText: strings.t("servers.copy_link").arg(rowWrap.modelData.name)
                    foreground: root.popupFg
                    accent: root.accent
                    fontSize: Style.font.body
                    iconSize: Style.font.body
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(4)
                    onClicked: root.copyShareLink(rowWrap.profId)
                  }

                  Button {
                    iconText: "\u{F03EB}"
                    tooltipText: strings.t("servers.edit").arg(rowWrap.modelData.name)
                    foreground: root.popupFg
                    accent: root.accent
                    fontSize: Style.font.body
                    iconSize: Style.font.body
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(4)
                    onClicked: root.openEditProfile(rowWrap.modelData)
                  }

                  Button {
                    iconText: "\u{F01B4}"
                    tooltipText: strings.t("servers.delete").arg(rowWrap.modelData.name)
                    foreground: root.popupFg
                    accent: root.accent
                    fontSize: Style.font.body
                    iconSize: Style.font.body
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(4)
                    onClicked: {
                      if (root.deleteConfirmId === rowWrap.profId) root.deleteConfirmId = ""
                      else root.deleteConfirmId = rowWrap.profId
                    }
                  }
                }
              }
            }

            // Inline delete confirmation
            BorderSurface {
              visible: root.deleteConfirmId === rowWrap.profId
              width: parent.width
              height: confirmRow.implicitHeight + Style.space(12)
              color: Style.normalFillFor(root.urgent, root.urgent)
              borderSpec: Border.controlSpec("normal", root.urgent, root.urgent)
              radius: Style.cornerRadius

              Row {
                id: confirmRow
                x: Style.space(10)
                width: parent.width - Style.space(20)
                anchors.verticalCenter: parent.verticalCenter
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  text: strings.t("servers.delete_confirm").arg(rowWrap.modelData.name)
                  color: root.urgent
                  font.family: Style.font.family
                  font.pixelSize: Style.font.bodySmall
                  width: parent.width - confirmCancel.width - confirmDelete.width - 2 * parent.spacing
                  elide: Text.ElideRight
                  anchors.verticalCenter: parent.verticalCenter
                }

                Button {
                  id: confirmCancel
                  text: strings.t("servers.cancel")
                  foreground: root.popupFg
                  accent: root.accent
                  fontSize: Style.font.caption
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(4)
                  anchors.verticalCenter: parent.verticalCenter
                  onClicked: root.deleteConfirmId = ""
                }

                Button {
                  id: confirmDelete
                  text: root.busyKind === "delete-profile" ? strings.t("status.working") : strings.t("servers.confirm_delete")
                  selected: true
                  foreground: root.urgent
                  accent: root.urgent
                  fontSize: Style.font.caption
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(4)
                  anchors.verticalCenter: parent.verticalCenter
                  onClicked: root.deleteProfile(rowWrap.profId)
                }
              }
            }
          }
        }

        // Share-link import
        Column {
          width: parent.width
          spacing: Style.space(4)

          Row {
            width: parent.width
            spacing: Style.space(6)

            TextField {
              id: linkField
              width: parent.width - pasteButton.width - addButton.width - 2 * parent.spacing
              foreground: root.popupFg
              accent: root.accent
              placeholderText: strings.t("link.placeholder")
              maximumLength: 8192
              onTextEdited: root.notice = ""
              onAccepted: root.addLink()
            }

            Button {
              id: pasteButton
              text: root.busyKind === "clipboard-connect" ? strings.t("status.working") : strings.t("link.clipboard")
              iconText: root.busyKind === "clipboard-connect" ? "\u{F0772}" : "\u{F0192}"
              iconSpinning: root.busyKind === "clipboard-connect"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: root.clipboardProxyConnect()
            }

            Button {
              id: addButton
              text: root.busyKind === "add-link" ? strings.t("status.working") : strings.t("link.add")
              iconText: root.busyKind === "add-link" ? "\u{F0772}" : "\u{F0415}"
              iconSpinning: root.busyKind === "add-link"
              selected: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(6)
              onClicked: root.addLink()
            }
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("link.hint")
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }

          FormLabel {
            text: strings.t("sub.title")
            width: parent.width
          }

          Row {
            width: parent.width
            spacing: Style.space(6)

            TextField {
              id: subField
              width: parent.width - subButton.width - parent.spacing
              foreground: root.popupFg
              accent: root.accent
              placeholderText: strings.t("sub.placeholder")
              maximumLength: 2048
              onTextEdited: root.notice = ""
              onAccepted: root.addSubscription()
            }

            Button {
              id: subButton
              text: root.busyKind === "import-sub" ? strings.t("status.working") : strings.t("sub.add")
              iconText: root.busyKind === "import-sub" ? "\u{F0772}" : "\u{F0E2E}"
              iconSpinning: root.busyKind === "import-sub"
              bordered: true
              focusable: true
              foreground: root.popupFg
              accent: root.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: root.addSubscription()
            }
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("sub.hint")
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }
        }

        // Settings (collapsible)
        Column {
          width: parent.width
          spacing: Style.space(8)

          Button {
            width: parent.width
            text: strings.t("settings.title")
            iconText: root.showSettings ? "\u{F0143}" : "\u{F0140}"
            leftAlign: true
            bordered: true
            focusable: true
            foreground: root.popupFg
            accent: root.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(10)
            verticalPadding: Style.space(6)
            onClicked: root.showSettings = !root.showSettings
          }

          Column {
            visible: root.showSettings
            width: parent.width
            spacing: Style.space(10)

            FormSwitch {
              label: strings.t("settings.auto_connect")
              description: strings.t("settings.auto_connect_desc")
              checked: root.appSettings.auto_connect === true
              onToggled: root.setAutoConnect(!root.appSettings.auto_connect)
            }

            FormSwitch {
              label: strings.t("settings.auto_failover")
              description: strings.t("settings.auto_failover_desc")
              checked: root.appSettings.auto_failover === true
              onToggled: root.setAutoFailover(!root.appSettings.auto_failover)
            }

            Column {
              width: parent.width
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.rotate"); width: parent.width }

              BoundDropdown {
                width: parent.width
                showLabel: false
                modelValue: String(root.appSettings.rotate_minutes || 0)
                options: root.rotateOptions
                foreground: root.popupFg
                background: Commons.Color.popups.background
                popupBorder: Commons.Color.popups.border
                accent: root.accent
                fontFamily: Style.font.family
                onChanged: function (value) { root.setRotateMinutes(value) }
              }

              Text {
                textFormat: Text.PlainText
                text: strings.t("settings.rotate_desc")
                color: root.dim
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                width: parent.width
                wrapMode: Text.WordWrap
              }
            }

            Row {
              width: parent.width
              spacing: Style.space(8)

              Column {
                width: parent.width - portApply.width - parent.spacing
                spacing: Style.space(4)

                FormLabel { text: strings.t("settings.port"); width: parent.width }

                TextField {
                  id: portSettingField
                  width: parent.width
                  foreground: root.popupFg
                  accent: root.accent
                  inputMethodHints: Qt.ImhDigitsOnly
                  validator: IntValidator { bottom: 1024; top: 65535 }
                  onTextEdited: root.portDirty = true
                  onAccepted: root.applyPort()
                }
              }

              Button {
                id: portApply
                text: strings.t("settings.apply")
                selected: true
                foreground: root.popupFg
                accent: root.accent
                fontSize: Style.font.bodySmall
                horizontalPadding: Style.space(10)
                verticalPadding: Style.space(6)
                anchors.verticalCenter: parent.verticalCenter
                onClicked: root.applyPort()
              }
            }
          }
        }
      }
    }

    // ---- editor page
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
    command: []
    running: false

    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.handleTestOutput(text)
    }

    onExited: function (exitCode) {
      root.testingId = ""
      testWatchdog.stop()
      if (root.testQueue && root.testQueue.length > 0) root.startNextTest()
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
    interval: 9000
    repeat: false
    onTriggered: {
      if (testProc.running) testProc.signal(9)
      if (root.testingId !== "") {
        var id = root.testingId
        root.testingId = ""
        root.setLatency(id, { error: "timeout" })
      }
      if (root.testQueue && root.testQueue.length > 0) root.startNextTest()
    }
  }
}
