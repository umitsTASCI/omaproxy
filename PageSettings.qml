import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Settings tab: routing mode, network/DNS/MTU, behaviour, split routing,
// blocking and the engine summary. The controller persists values and
// reconnects the tunnel only when needed.
Item {
  id: page

  property var controller: null

  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: Commons.Color.urgent

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  readonly property var dnsStrategyOptions: [
    { value: "prefer_ipv4", label: strings.t("dns.prefer_ipv4") },
    { value: "ipv4_only", label: strings.t("dns.ipv4_only") },
    { value: "prefer_ipv6", label: strings.t("dns.prefer_ipv6") },
    { value: "ipv6_only", label: strings.t("dns.ipv6_only") }
  ]

  readonly property var rotateOptions: [
    { value: "0", label: strings.t("settings.rotate_off") },
    { value: "5", label: strings.t("settings.rotate_minutes").arg(5) },
    { value: "15", label: strings.t("settings.rotate_minutes").arg(15) },
    { value: "30", label: strings.t("settings.rotate_minutes").arg(30) },
    { value: "60", label: strings.t("settings.rotate_minutes").arg(60) },
    { value: "120", label: strings.t("settings.rotate_minutes").arg(120) }
  ]

  function syncFields() {
    var s = page.controller ? page.controller.appSettings : null
    if (!s) return
    if (!portField.activeFocus) portField.text = String(s.port)
    if (!dnsField.activeFocus) dnsField.text = String(s.dns_server || "")
    if (!mtuField.activeFocus) mtuField.text = String(s.mtu || 9000)
    if (!bypassDomainsField.activeFocus) bypassDomainsField.text = (s.bypass_domains || []).join(", ")
    if (!bypassIpsField.activeFocus) bypassIpsField.text = (s.bypass_ips || []).join(", ")
    if (!bypassProcessesField.activeFocus) bypassProcessesField.text = (s.bypass_processes || []).join(", ")
    if (!blockDomainsField.activeFocus) blockDomainsField.text = (s.block_domains || []).join(", ")
  }

  Connections {
    target: page.controller
    function onAppSettingsChanged() { page.syncFields() }
  }

  Component.onCompleted: page.syncFields()

  Flickable {
    id: flick
    anchors.fill: parent
    contentWidth: width
    contentHeight: col.implicitHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    interactive: contentHeight > height

    Column {
      id: col
      width: flick.width
      spacing: Style.space(12)

      // ---- tunnel mode
      SectionCard {
        width: parent.width
        title: strings.t("settings.mode_title")
        iconText: Model.GLYPHS.tun
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(8)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              width: (parent.width - 2 * parent.spacing) / 3
              text: strings.t("mode.tun")
              iconText: Model.GLYPHS.tun
              selected: page.controller.routeMode === "tun"
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(8)
              onClicked: page.controller.setMode("tun")
            }

            Button {
              width: (parent.width - 2 * parent.spacing) / 3
              text: strings.t("mode.proxy")
              iconText: Model.GLYPHS.proxy
              selected: page.controller.routeMode === "proxy"
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(8)
              onClicked: page.controller.setMode("proxy")
            }

            Button {
              width: (parent.width - 2 * parent.spacing) / 3
              text: strings.t("mode.local")
              iconText: "\u{F0425}"
              selected: page.controller.routeMode === "local"
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(8)
              onClicked: page.controller.setMode("local")
            }
          }

          Text {
            textFormat: Text.PlainText
            text: page.controller.routeMode === "proxy" ? strings.t("mode.proxy_desc")
              : (page.controller.routeMode === "local" ? strings.t("mode.local_desc") : strings.t("mode.tun_desc"))
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("settings.apply_hint")
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }
        }
      }

      // ---- network & DNS
      SectionCard {
        width: parent.width
        title: strings.t("settings.network_title")
        iconText: "\u{F0425}"
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(10)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Column {
              width: (parent.width - 2 * parent.spacing) / 3
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.dns_server"); width: parent.width }

              TextField {
                id: dnsField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                placeholderText: strings.t("settings.dns_server_placeholder")
                maximumLength: 253
                onAccepted: page.applyNetwork()
              }
            }

            Column {
              width: (parent.width - 2 * parent.spacing) / 3
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.dns_strategy"); width: parent.width }

              BoundDropdown {
                width: parent.width
                showLabel: false
                modelValue: page.controller.appSettings.dns_strategy
                options: page.dnsStrategyOptions
                foreground: page.fg
                background: Commons.Color.popups.background
                popupBorder: Commons.Color.popups.border
                accent: page.accent
                fontFamily: Style.font.family
                onChanged: function (value) { page.controller.setDnsStrategy(value) }
              }
            }

            Column {
              width: (parent.width - 2 * parent.spacing) / 3
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.mtu"); width: parent.width }

              TextField {
                id: mtuField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                inputMethodHints: Qt.ImhDigitsOnly
                validator: IntValidator { bottom: 576; top: 9000 }
                onAccepted: page.applyNetwork()
              }
            }
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("settings.mtu_desc")
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }

          Row {
            width: parent.width
            spacing: Style.space(8)

            Column {
              width: parent.width - networkApplyButton.width - parent.spacing
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.port"); width: parent.width }

              TextField {
                id: portField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                inputMethodHints: Qt.ImhDigitsOnly
                validator: IntValidator { bottom: 1024; top: 65535 }
                onAccepted: page.applyNetwork()
              }
            }

            Button {
              id: networkApplyButton
              text: page.controller.busyKind === "network-settings" ? strings.t("status.working")
                : strings.t("settings.apply_network")
              iconText: page.controller.busyKind === "network-settings" ? "\u{F0772}" : "\u{F012C}"
              iconSpinning: page.controller.busyKind === "network-settings"
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(7)
              anchors.verticalCenter: parent.verticalCenter
              onClicked: page.applyNetwork()
            }
          }
        }
      }

      // ---- split routing & blocking
      SectionCard {
        width: parent.width
        title: strings.t("settings.routing_title")
        subtitle: strings.t("settings.routing_desc")
        iconText: "\u{F0425}"
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(9)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Column {
              width: (parent.width - parent.spacing) / 2
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.bypass_domains"); width: parent.width }

              TextField {
                id: bypassDomainsField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                placeholderText: strings.t("settings.bypass_domains_placeholder")
                maximumLength: 4096
              }
            }

            Column {
              width: (parent.width - parent.spacing) / 2
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.block_domains"); width: parent.width }

              TextField {
                id: blockDomainsField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                placeholderText: strings.t("settings.block_domains_placeholder")
                maximumLength: 4096
              }
            }
          }

          Row {
            width: parent.width
            spacing: Style.space(8)

            Column {
              width: (parent.width - parent.spacing) / 2
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.bypass_ips"); width: parent.width }

              TextField {
                id: bypassIpsField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                placeholderText: strings.t("settings.bypass_ips_placeholder")
                maximumLength: 4096
              }
            }

            Column {
              width: (parent.width - parent.spacing) / 2
              spacing: Style.space(4)

              FormLabel { text: strings.t("settings.bypass_processes"); width: parent.width }

              TextField {
                id: bypassProcessesField
                width: parent.width
                foreground: page.fg
                accent: page.accent
                placeholderText: strings.t("settings.bypass_processes_placeholder")
                maximumLength: 2048
              }
            }
          }

          Button {
            text: page.controller.busyKind === "routing-settings" ? strings.t("status.working")
              : strings.t("settings.save_routing")
            iconText: page.controller.busyKind === "routing-settings" ? "\u{F0772}" : "\u{F012C}"
            iconSpinning: page.controller.busyKind === "routing-settings"
            selected: true
            focusable: true
            foreground: page.fg
            accent: page.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(10)
            verticalPadding: Style.space(7)
            onClicked: page.applyRouting()
          }
        }
      }

      // ---- behaviour
      SectionCard {
        width: parent.width
        title: strings.t("settings.behaviour_title")
        iconText: "\u{F0493}"
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(10)

          FormSwitch {
            label: strings.t("settings.auto_connect")
            description: strings.t("settings.auto_connect_desc")
            checked: page.controller.appSettings.auto_connect === true
            onToggled: page.controller.setAutoConnect(!(page.controller.appSettings.auto_connect === true))
          }

          FormSwitch {
            label: strings.t("settings.auto_reconnect")
            description: strings.t("settings.auto_reconnect_desc")
            checked: page.controller.appSettings.auto_reconnect === true
            onToggled: page.controller.setAutoReconnect(!(page.controller.appSettings.auto_reconnect === true))
          }

          FormSwitch {
            label: strings.t("settings.auto_failover")
            description: strings.t("settings.auto_failover_desc")
            checked: page.controller.appSettings.auto_failover === true
            onToggled: page.controller.setAutoFailover(!(page.controller.appSettings.auto_failover === true))
          }

          Column {
            width: parent.width
            spacing: Style.space(4)

            FormLabel { text: strings.t("settings.rotate"); width: parent.width }

            BoundDropdown {
              width: parent.width
              showLabel: false
              modelValue: String(page.controller.appSettings.rotate_minutes || 0)
              options: page.rotateOptions
              foreground: page.fg
              background: Commons.Color.popups.background
              popupBorder: Commons.Color.popups.border
              accent: page.accent
              fontFamily: Style.font.family
              onChanged: function (value) { page.controller.setRotateMinutes(value) }
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t("settings.rotate_desc")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }
          }
        }
      }

      // ---- engine summary
      SectionCard {
        width: parent.width
        title: strings.t("engine.title")
        subtitle: page.controller.engineInfo.path
        iconText: "\u{F0218}"
        foreground: page.fg
        accent: page.accent
        highlighted: page.controller.engineNeedsSetup

        Column {
          width: parent.width
          spacing: Style.space(8)

          Row {
            width: parent.width
            spacing: Style.space(8)

            MetricCard {
              width: (parent.width - 2 * parent.spacing) / 3
              label: strings.t("engine.version")
              value: page.controller.engineInfo.version !== "" ? page.controller.engineInfo.version : "\u2014"
              foreground: page.fg
              accent: page.accent
            }

            MetricCard {
              width: (parent.width - 2 * parent.spacing) / 3
              label: strings.t("engine.title")
              value: page.controller.engineInfo.installed
                ? strings.t("engine.installed") : strings.t("engine.not_installed")
              foreground: page.fg
              accent: page.accent
              valueColor: page.controller.engineInfo.installed ? page.fg : page.urgent
            }

            MetricCard {
              width: (parent.width - 2 * parent.spacing) / 3
              label: strings.t("engine.tun")
              value: page.controller.engineInfo.tun_capable
                ? strings.t("engine.granted") : strings.t("engine.missing")
              foreground: page.fg
              accent: page.accent
              valueColor: page.controller.engineInfo.tun_capable ? page.fg : page.urgent
            }
          }

          Row {
            visible: page.controller.engineNeedsSetup
            width: parent.width
            spacing: Style.space(8)

            Button {
              visible: page.controller.needsInstall
              text: page.controller.busyKind === "setup-install" ? strings.t("setup.installing") : strings.t("setup.install")
              iconText: page.controller.busyKind === "setup-install" ? "\u{F0772}" : "\u{F0E2E}"
              iconSpinning: page.controller.busyKind === "setup-install"
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(6)
              onClicked: page.controller.installEngine()
            }

            Button {
              visible: page.controller.needsCap && !page.controller.needsInstall
              text: page.controller.busyKind === "setup-cap" ? strings.t("setup.granting") : strings.t("setup.grant")
              iconText: page.controller.busyKind === "setup-cap" ? "\u{F0772}" : "\u{F0BC4}"
              iconSpinning: page.controller.busyKind === "setup-cap"
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(6)
              onClicked: page.controller.grantTun()
            }
          }
        }
      }
    }
  }

  function applyNetwork() {
    if (!page.controller) return
    page.controller.applyNetworkSettings(portField.text, dnsField.text, mtuField.text)
  }

  function applyRouting() {
    if (!page.controller) return
    page.controller.saveRouting(bypassDomainsField.text, bypassIpsField.text,
      bypassProcessesField.text, blockDomainsField.text)
  }
}
