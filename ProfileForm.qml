import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Manual server editor. Every field the backend understands is reachable
// here; the backend normalizes and validates the object built on Save.
Item {
  id: form

  property string editId: ""
  property bool busy: false

  readonly property bool editing: editId !== ""
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent

  readonly property bool tlsAvailable: Model.supportsTls(protocol)
  readonly property bool tlsForced: Model.forcesTls(protocol)
  readonly property bool tlsActive: tlsAvailable && (tlsForced || tlsEnabled || realityEnabled)
  readonly property bool realityAvailable: Model.supportsReality(protocol)
  readonly property bool transportAvailable: Model.supportsTransport(protocol)
  readonly property bool flowAvailable: Model.supportsFlow(protocol) && transport === "tcp"
  readonly property bool pathAvailable: transport === "ws" || transport === "http" || transport === "httpupgrade"
  readonly property bool serviceAvailable: transport === "grpc"

  property string protocol: "vless"
  property string transport: "tcp"
  property string flow: ""
  property string method: "aes-256-gcm"
  property string security: "auto"
  property string fingerprint: "chrome"
  property bool tlsEnabled: true
  property bool insecure: false
  property bool realityEnabled: false
  property bool showPassword: false

  signal submitted(var profile)
  signal cancelled()

  implicitWidth: col.implicitWidth
  implicitHeight: col.implicitHeight

  function protocolOptions() {
    return [
      { value: "vless", label: "VLESS" },
      { value: "vmess", label: "VMess" },
      { value: "trojan", label: "Trojan" },
      { value: "shadowsocks", label: "Shadowsocks" },
      { value: "hysteria2", label: "Hysteria2" },
      { value: "socks", label: "SOCKS5" },
      { value: "http", label: "HTTP" }
    ]
  }

  function flowOptions() {
    return [
      { value: "", label: strings.t("form.flow_none") },
      { value: "xtls-rprx-vision", label: strings.t("form.flow_vision") },
      { value: "xtls-rprx-vision-udp443", label: strings.t("form.flow_vision_udp") }
    ]
  }

  function transportOptions() {
    return [
      { value: "tcp", label: strings.t("form.transport_tcp") },
      { value: "ws", label: strings.t("form.transport_ws") },
      { value: "grpc", label: strings.t("form.transport_grpc") },
      { value: "http", label: strings.t("form.transport_http") },
      { value: "httpupgrade", label: strings.t("form.transport_httpupgrade") }
    ]
  }

  function fingerprintOptions() {
    var out = [{ value: "", label: strings.t("form.fingerprint_none") }]
    for (var i = 1; i < Model.FINGERPRINTS.length; i++)
      out.push({ value: Model.FINGERPRINTS[i], label: Model.FINGERPRINTS[i] })
    return out
  }

  function methodOptions() {
    var out = []
    for (var i = 0; i < Model.SS_METHODS.length; i++)
      out.push({ value: Model.SS_METHODS[i], label: Model.SS_METHODS[i] })
    return out
  }

  function securityOptions() {
    var out = []
    for (var i = 0; i < Model.VMESS_SECURITY.length; i++)
      out.push({ value: Model.VMESS_SECURITY[i], label: Model.VMESS_SECURITY[i] })
    return out
  }

  function setProtocol(value) {
    if (Model.PROTOCOLS.indexOf(value) === -1) return
    protocol = value
    if (Model.forcesTls(value)) tlsEnabled = true
    else if (value === "http" || value === "socks" || value === "shadowsocks") tlsEnabled = false
    if (!Model.supportsReality(value)) realityEnabled = false
    if (!Model.supportsTransport(value)) {
      transport = "tcp"
      flow = ""
    }
    if (!Model.supportsFlow(value)) flow = ""
  }

  function setTransport(value) {
    if (Model.TRANSPORTS.indexOf(value) === -1) return
    transport = value
    if (value !== "tcp") flow = ""
  }

  function setTls(value) {
    tlsEnabled = value
    if (!value) realityEnabled = false
  }

  function load(profile) {
    var d = profile && typeof profile === "object" ? profile : Model.emptyProfile()
    editId = typeof d.id === "string" ? d.id : ""
    nameField.text = typeof d.name === "string" ? d.name : ""
    serverField.text = typeof d.server === "string" ? d.server : ""
    portField.text = d.server_port ? String(d.server_port) : "443"
    protocol = Model.PROTOCOLS.indexOf(d.type) !== -1 ? d.type : "vless"
    uuidField.text = typeof d.uuid === "string" ? d.uuid : ""
    usernameField.text = typeof d.username === "string" ? d.username : ""
    passwordField.text = typeof d.password === "string" ? d.password : ""
    showPassword = false
    method = Model.SS_METHODS.indexOf(d.method) !== -1 ? d.method : "aes-256-gcm"
    security = Model.VMESS_SECURITY.indexOf(d.security) !== -1 ? d.security : "auto"
    alterField.text = d.alter_id !== undefined && d.alter_id !== null ? String(d.alter_id) : "0"
    flow = Model.FLOWS.indexOf(d.flow) !== -1 ? d.flow : ""

    var tr = d.transport && typeof d.transport === "object" ? d.transport : {}
    transport = Model.TRANSPORTS.indexOf(tr.type) !== -1 ? tr.type : "tcp"
    pathField.text = typeof tr.path === "string" ? tr.path : ""
    hostField.text = typeof tr.host === "string" ? tr.host : ""
    serviceField.text = typeof tr.service_name === "string" ? tr.service_name : ""
    groupField.text = typeof d.group === "string" ? d.group : ""

    var tls = d.tls && typeof d.tls === "object" ? d.tls : {}
    tlsEnabled = tls.enabled !== undefined
      ? tls.enabled === true
      : (d.type === undefined || d.type === "vless" || d.type === "vmess")
    sniField.text = typeof tls.server_name === "string" ? tls.server_name : ""
    insecure = tls.insecure === true
    alpnField.text = Array.isArray(tls.alpn) ? tls.alpn.join(", ") : ""
    fingerprint = typeof tls.fingerprint === "string" && Model.FINGERPRINTS.indexOf(tls.fingerprint) !== -1
      ? tls.fingerprint : ""
    var reality = tls.reality && typeof tls.reality === "object" ? tls.reality : {}
    realityEnabled = reality.enabled === true
    publicKeyField.text = typeof reality.public_key === "string" ? reality.public_key : ""
    shortIdField.text = typeof reality.short_id === "string" ? reality.short_id : ""

    if (Model.forcesTls(protocol)) tlsEnabled = true
  }

  function buildProfile() {
    var tls = tlsActive
    var reality = realityEnabled && realityAvailable && tls
    var alpn = []
    var rawAlpn = alpnField.text.split(",")
    for (var i = 0; i < rawAlpn.length; i++) {
      var part = rawAlpn[i].trim()
      if (part !== "") alpn.push(part)
    }
    var profile = {
      type: protocol,
      name: nameField.text.trim(),
      group: groupField.text.trim(),
      server: serverField.text.trim(),
      server_port: portField.text.trim(),
      uuid: (protocol === "vless" || protocol === "vmess") ? uuidField.text.trim() : "",
      username: Model.supportsUsername(protocol) ? usernameField.text.trim() : "",
      password: Model.supportsPassword(protocol) ? passwordField.text : "",
      method: protocol === "shadowsocks" ? method : "",
      security: protocol === "vmess" ? security : "",
      alter_id: protocol === "vmess" ? alterField.text.trim() : 0,
      flow: protocol === "vless" && transport === "tcp" ? flow : "",
      tls: {
        enabled: tls,
        server_name: tls ? sniField.text.trim() : "",
        insecure: tls ? insecure : false,
        alpn: tls ? alpn : [],
        fingerprint: tls ? fingerprint : "",
        reality: {
          enabled: reality,
          public_key: reality ? publicKeyField.text.trim() : "",
          short_id: reality ? shortIdField.text.trim() : ""
        }
      },
      transport: {
        type: Model.supportsTransport(protocol) ? transport : "tcp",
        path: (Model.supportsTransport(protocol) && pathAvailable) ? pathField.text.trim() : "",
        host: (Model.supportsTransport(protocol) && pathAvailable) ? hostField.text.trim() : "",
        service_name: (Model.supportsTransport(protocol) && serviceAvailable) ? serviceField.text.trim() : ""
      }
    }
    if (editId !== "") profile.id = editId
    return profile
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  Column {
    id: col
    width: form.width
    spacing: Style.space(10)

    // ---- Name and protocol
    Row {
      width: parent.width
      spacing: Style.space(8)

      Column {
        width: (parent.width - parent.spacing) / 2
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.name"); width: parent.width }
        TextField {
          id: nameField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          placeholderText: strings.t("form.name_placeholder")
          onAccepted: form.submitted(form.buildProfile())
        }
      }

      Column {
        width: (parent.width - parent.spacing) / 2
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.protocol"); width: parent.width }
        BoundDropdown {
          width: parent.width
          showLabel: false
          modelValue: form.protocol
          options: form.protocolOptions()
          foreground: form.fg
          background: Commons.Color.popups.background
          popupBorder: Commons.Color.popups.border
          accent: form.accent
          fontFamily: Style.font.family
          onChanged: function (value) { form.setProtocol(value) }
        }
      }
    }

    // ---- Group
    Column {
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.group"); width: parent.width }
      TextField {
        id: groupField
        width: parent.width
        foreground: form.fg
        accent: form.accent
        placeholderText: strings.t("form.group_placeholder")
        onAccepted: form.submitted(form.buildProfile())
      }
    }

    // ---- Server and port
    Row {
      width: parent.width
      spacing: Style.space(8)

      Column {
        width: parent.width - portCol.width - parent.spacing
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.server"); width: parent.width }
        TextField {
          id: serverField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          placeholderText: strings.t("form.server_placeholder")
          onAccepted: form.submitted(form.buildProfile())
        }
      }

      Column {
        id: portCol
        width: Style.space(88)
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.port"); width: parent.width }
        TextField {
          id: portField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          inputMethodHints: Qt.ImhDigitsOnly
          validator: IntValidator { bottom: 1; top: 65535 }
          onAccepted: form.submitted(form.buildProfile())
        }
      }
    }

    // ---- VLESS / VMess UUID
    Column {
      visible: form.protocol === "vless" || form.protocol === "vmess"
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.uuid"); width: parent.width }
      TextField {
        id: uuidField
        width: parent.width
        foreground: form.fg
        accent: form.accent
        placeholderText: strings.t("form.uuid_placeholder")
        onAccepted: form.submitted(form.buildProfile())
      }
    }

    // ---- VLESS flow
    Column {
      visible: form.flowAvailable
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.flow"); width: parent.width }
      BoundDropdown {
        width: parent.width
        showLabel: false
        modelValue: form.flow
        options: form.flowOptions()
        foreground: form.fg
        background: Commons.Color.popups.background
        popupBorder: Commons.Color.popups.border
        accent: form.accent
        fontFamily: Style.font.family
        onChanged: function (value) { form.flow = value }
      }
    }

    // ---- VMess security and alter ID
    Row {
      visible: form.protocol === "vmess"
      width: parent.width
      spacing: Style.space(8)

      Column {
        width: parent.width - alterCol.width - parent.spacing
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.vmess_security"); width: parent.width }
        BoundDropdown {
          width: parent.width
          showLabel: false
          modelValue: form.security
          options: form.securityOptions()
          foreground: form.fg
          background: Commons.Color.popups.background
          popupBorder: Commons.Color.popups.border
          accent: form.accent
          fontFamily: Style.font.family
          onChanged: function (value) { form.security = value }
        }
      }

      Column {
        id: alterCol
        width: Style.space(88)
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.alter_id"); width: parent.width }
        TextField {
          id: alterField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          inputMethodHints: Qt.ImhDigitsOnly
          validator: IntValidator { bottom: 0; top: 65535 }
        }
      }
    }

    // ---- Shadowsocks method
    Column {
      visible: form.protocol === "shadowsocks"
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.method"); width: parent.width }
      BoundDropdown {
        width: parent.width
        showLabel: false
        modelValue: form.method
        options: form.methodOptions()
        foreground: form.fg
        background: Commons.Color.popups.background
        popupBorder: Commons.Color.popups.border
        accent: form.accent
        fontFamily: Style.font.family
        onChanged: function (value) { form.method = value }
      }
    }

    // ---- SOCKS5 username
    Column {
      visible: Model.supportsUsername(form.protocol)
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.username"); width: parent.width }
      TextField {
        id: usernameField
        width: parent.width
        foreground: form.fg
        accent: form.accent
        placeholderText: strings.t("form.username_placeholder")
        onAccepted: form.submitted(form.buildProfile())
      }
    }

    // ---- Password (Trojan, Shadowsocks, Hysteria2, SOCKS5)
    Column {
      visible: Model.supportsPassword(form.protocol)
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.password"); width: parent.width }
      Item {
        width: parent.width
        implicitHeight: passwordField.implicitHeight
        TextField {
          id: passwordField
          anchors.left: parent.left
          anchors.right: revealButton.left
          anchors.rightMargin: Style.space(6)
          anchors.verticalCenter: parent.verticalCenter
          foreground: form.fg
          accent: form.accent
          password: true
          revealed: form.showPassword
          onAccepted: form.submitted(form.buildProfile())
        }
        Button {
          id: revealButton
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          text: form.showPassword ? strings.t("form.hide_secret") : strings.t("form.show_secret")
          iconText: form.showPassword ? "\u{F0209}" : "\u{F0208}"
          fontSize: Style.font.caption
          iconSize: Style.font.caption
          horizontalPadding: Style.space(8)
          verticalPadding: Style.space(4)
          foreground: form.fg
          accent: form.accent
          bordered: true
          onClicked: form.showPassword = !form.showPassword
        }
      }
    }

    // ---- Transport
    Column {
      visible: form.transportAvailable
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.transport"); width: parent.width }
      BoundDropdown {
        width: parent.width
        showLabel: false
        modelValue: form.transport
        options: form.transportOptions()
        foreground: form.fg
        background: Commons.Color.popups.background
        popupBorder: Commons.Color.popups.border
        accent: form.accent
        fontFamily: Style.font.family
        onChanged: function (value) { form.setTransport(value) }
      }
    }

    // ---- WebSocket / HTTP / HTTPUpgrade path and host
    Column {
      visible: form.transportAvailable && form.pathAvailable
      width: parent.width
      spacing: Style.space(8)

      Column {
        width: parent.width
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.path"); width: parent.width }
        TextField {
          id: pathField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          placeholderText: strings.t("form.path_placeholder")
        }
      }

      Column {
        width: parent.width
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.host"); width: parent.width }
        TextField {
          id: hostField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          placeholderText: strings.t("form.host_placeholder")
        }
      }
    }

    // ---- gRPC service name
    Column {
      visible: form.transportAvailable && form.serviceAvailable
      width: parent.width
      spacing: Style.space(4)
      FormLabel { text: strings.t("form.service_name"); width: parent.width }
      TextField {
        id: serviceField
        width: parent.width
        foreground: form.fg
        accent: form.accent
        placeholderText: strings.t("form.service_name_placeholder")
      }
    }

    // ---- TLS
    Rectangle {
      visible: form.tlsAvailable
      width: parent.width
      height: 1
      color: Style.normalBorderFor(form.fg, form.accent)
    }

    FormLabel {
      visible: form.tlsAvailable
      text: strings.t("form.section_tls")
      color: form.fg
      font.pixelSize: Style.font.bodySmall
      width: parent.width
    }

    FormSwitch {
      visible: form.tlsAvailable
      label: strings.t("form.tls_enable")
      description: form.tlsForced ? strings.t("form.tls_forced") : ""
      checked: form.tlsActive
      switchEnabled: form.tlsAvailable && !form.tlsForced
      onToggled: form.setTls(!form.tlsActive)
    }

    Column {
      visible: form.tlsActive
      width: parent.width
      spacing: Style.space(10)

      Column {
        width: parent.width
        spacing: Style.space(4)
        FormLabel { text: strings.t("form.sni"); width: parent.width }
        TextField {
          id: sniField
          width: parent.width
          foreground: form.fg
          accent: form.accent
          placeholderText: strings.t("form.sni_placeholder")
        }
      }

      Row {
        width: parent.width
        spacing: Style.space(8)

        Column {
          width: (parent.width - parent.spacing) / 2
          spacing: Style.space(4)
          FormLabel { text: strings.t("form.fingerprint"); width: parent.width }
          BoundDropdown {
            width: parent.width
            showLabel: false
            modelValue: form.fingerprint
            options: form.fingerprintOptions()
            foreground: form.fg
            background: Commons.Color.popups.background
            popupBorder: Commons.Color.popups.border
            accent: form.accent
            fontFamily: Style.font.family
            onChanged: function (value) { form.fingerprint = value }
          }
        }

        Column {
          width: (parent.width - parent.spacing) / 2
          spacing: Style.space(4)
          FormLabel { text: strings.t("form.alpn"); width: parent.width }
          TextField {
            id: alpnField
            width: parent.width
            foreground: form.fg
            accent: form.accent
            placeholderText: strings.t("form.alpn_placeholder")
          }
        }
      }

      FormSwitch {
        label: strings.t("form.insecure")
        description: strings.t("form.insecure_desc")
        checked: form.insecure
        onToggled: form.insecure = !form.insecure
      }

      Rectangle {
        visible: form.realityAvailable
        width: parent.width
        height: 1
        color: Style.normalBorderFor(form.fg, form.accent)
      }

      FormSwitch {
        visible: form.realityAvailable
        label: strings.t("form.reality_enable")
        description: strings.t("form.reality_hint")
        checked: form.realityEnabled
        onToggled: {
          form.realityEnabled = !form.realityEnabled
          if (form.realityEnabled && form.fingerprint === "") form.fingerprint = "chrome"
        }
      }

      Column {
        visible: form.realityAvailable && form.realityEnabled
        width: parent.width
        spacing: Style.space(8)

        Column {
          width: parent.width
          spacing: Style.space(4)
          FormLabel { text: strings.t("form.reality_public_key"); width: parent.width }
          TextField {
            id: publicKeyField
            width: parent.width
            foreground: form.fg
            accent: form.accent
          }
        }

        Column {
          width: parent.width
          spacing: Style.space(4)
          FormLabel { text: strings.t("form.reality_short_id"); width: parent.width }
          TextField {
            id: shortIdField
            width: parent.width
            foreground: form.fg
            accent: form.accent
            placeholderText: strings.t("form.reality_short_id_placeholder")
          }
        }
      }
    }
  }
}
