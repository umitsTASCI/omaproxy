import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Dashboard tab: connection hero, live metrics, traffic graph and quick
// actions. All state belongs to the controller; this file only renders it.
Item {
  id: page

  property var controller: null

  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: Commons.Color.urgent

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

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

      // ---- connection hero
      BorderSurface {
        width: parent.width
        height: heroCol.implicitHeight + Style.space(28)
        color: page.controller.connected ? Style.selectedFillFor(page.fg, page.accent)
          : Style.normalFillFor(page.fg, page.accent)
        borderSpec: Border.controlSpec(page.controller.connected ? "selected" : "normal",
          page.controller.connected ? page.accent : page.fg, page.accent)
        radius: Style.cornerRadius

        Column {
          id: heroCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(14)
          spacing: Style.space(11)

          Row {
            width: parent.width
            spacing: Style.space(10)

            Text {
              id: heroGlyph
              textFormat: Text.PlainText
              text: page.controller.headerGlyph
              color: page.controller.connected ? page.accent
                : (page.controller.hasError ? page.urgent : page.dim)
              font.family: Style.font.family
              font.pixelSize: Style.font.iconLarge
              anchors.verticalCenter: parent.verticalCenter
            }

            Column {
              width: parent.width - heroGlyph.width - heroModeBadge.width - 2 * parent.spacing
              spacing: Style.space(2)
              anchors.verticalCenter: parent.verticalCenter

              Row {
                width: parent.width
                spacing: Style.space(7)

                Text {
                  textFormat: Text.PlainText
                  text: page.controller.connected ? page.controller.connectedName
                    : (page.controller.routeName !== "" ? page.controller.routeName : strings.t("dash.route_none"))
                  color: page.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  width: Math.min(implicitWidth, parent.width)
                  elide: Text.ElideRight
                  anchors.verticalCenter: parent.verticalCenter
                }
              }

              Text {
                textFormat: Text.PlainText
                text: page.controller.connected
                  ? strings.t("dash.local_port_hint").arg(String(page.controller.runState.port || page.controller.appSettings.port))
                  : (page.controller.activeProfile !== null
                    ? Model.profileSubtitle(page.controller.activeProfile)
                    : strings.t("connect.no_profile"))
                color: page.controller.connected ? page.accent : page.dim
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                width: parent.width
                elide: Text.ElideRight
              }
            }

            Badge {
              id: heroModeBadge
              text: page.controller.modeLabel
              tint: page.controller.connected ? page.accent : page.fg
              foreground: page.fg
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          // primary controls: connect + proxy connect + change IP
          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              id: connectButton
              width: Math.max(Style.space(150), parent.width - proxyButton.width - ipButton.width - 2 * parent.spacing)
              text: page.controller.toggleLabel
              iconText: page.controller.toggleIcon
              iconSpinning: page.controller.toggleBusy
              iconSize: Style.font.iconLarge
              fontSize: Style.font.subtitle
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              horizontalPadding: Style.space(12)
              verticalPadding: Style.space(8)
              onClicked: page.controller.toggleConnection()
            }

            Button {
              id: proxyButton
              width: Style.space(150)
              text: page.controller.busyKind === "proxy-connect"
                ? strings.t("connect.connecting") : strings.t("action.proxy_connect")
              iconText: page.controller.busyKind === "proxy-connect" ? "\u{F0772}" : Model.GLYPHS.proxy
              iconSpinning: page.controller.busyKind === "proxy-connect"
              selected: page.controller.connected && page.controller.runState.mode === "proxy"
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(8)
              onClicked: page.controller.connectProxy()
            }

            Button {
              id: ipButton
              width: Style.space(130)
              text: page.controller.busyKind === "ip-change"
                ? strings.t("action.ip_changing") : strings.t("action.ip_change")
              iconText: page.controller.busyKind === "ip-change" ? "\u{F0772}" : "\u{F0450}"
              iconSpinning: page.controller.busyKind === "ip-change"
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(8)
              onClicked: page.controller.changeIp()
            }
          }

          // routing mode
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
              verticalPadding: Style.space(6)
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
              verticalPadding: Style.space(6)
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
              verticalPadding: Style.space(6)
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

        }
      }

      // ---- metric tiles
      Row {
        id: metricRow
        width: parent.width
        spacing: Style.space(10)

        readonly property real usableWidth: width - 3 * spacing

        MetricCard {
          width: Math.floor(metricRow.usableWidth * 0.31)
          label: strings.t("stats.exit_ip")
          value: page.controller.exitInfoLoading ? "\u2026" : page.controller.exitIpLabel
          caption: page.controller.exitIpLabel !== "\u2014"
            ? (page.controller.exitLocationLabel + (page.controller.exitIspLabel !== "" ? " \u00B7 " + page.controller.exitIspLabel : ""))
            : (page.controller.connected ? strings.t("dash.exit_waiting") : "\u2014")
          badge: Model.flagEmoji(page.controller.exitInfo ? page.controller.exitInfo.country_code : "")
          highlighted: page.controller.connected
          interactive: page.controller.connected
          foreground: page.fg
          accent: page.accent
          onClicked: page.controller.fetchExitInfo()
        }

        MetricCard {
          width: Math.floor(metricRow.usableWidth * 0.23)
          label: strings.t("stats.uptime")
          value: page.controller.connected ? page.controller.uptimeText : "\u2014"
          caption: page.controller.connected && page.controller.healthLabel !== ""
            ? page.controller.healthLabel : "\u2014"
          highlighted: page.controller.connected
          foreground: page.fg
          accent: page.accent
        }

        MetricCard {
          width: Math.floor(metricRow.usableWidth * 0.25)
          label: strings.t("dash.active_connections")
          value: page.controller.connected ? String(page.controller.connActive) : "\u2014"
          caption: page.controller.connected
            ? "\u2193 " + Model.formatBytes(page.controller.connDownTotal) + "  \u2191 " + Model.formatBytes(page.controller.connUpTotal)
            : "\u2014"
          highlighted: page.controller.connected
          interactive: true
          foreground: page.fg
          accent: page.accent
          onClicked: page.controller.gotoTab("tools")
        }

        MetricCard {
          width: metricRow.usableWidth - Math.floor(metricRow.usableWidth * 0.31)
            - Math.floor(metricRow.usableWidth * 0.23) - Math.floor(metricRow.usableWidth * 0.25)
          label: strings.t("dash.speed")
          value: page.controller.speedResult ? String(page.controller.speedResult.mbps) : "\u2014"
          caption: page.controller.speedResult ? "Mbps" : (page.controller.speedTesting ? strings.t("tools.speed_running") : "Mbps")
          busy: page.controller.speedTesting
          interactive: true
          foreground: page.fg
          accent: page.accent
          onClicked: page.controller.gotoTab("tools")
        }
      }

      // ---- live traffic
      SectionCard {
        width: parent.width
        title: strings.t("dash.traffic_title")
        subtitle: page.controller.connected
          ? "\u2193 " + Model.formatBytes(page.controller.trafficDown, true) + "   \u2191 " + Model.formatBytes(page.controller.trafficUp, true)
          : strings.t("dash.traffic_waiting")
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(6)

          TrafficChart {
            width: parent.width
            height: Style.space(122)
            visible: page.controller.connected
            downSeries: page.controller.trafficDownSeries
            upSeries: page.controller.trafficUpSeries
            foreground: page.fg
            accent: page.accent
          }

          Text {
            visible: !page.controller.connected
            width: parent.width
            height: Style.space(122)
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            textFormat: Text.PlainText
            text: strings.t("dash.traffic_waiting")
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Row {
            visible: page.controller.connected
            width: parent.width
            spacing: Style.space(14)

            Row {
              spacing: Style.space(5)
              Rectangle {
                width: Style.space(8)
                height: width
                radius: width / 2
                color: page.accent
                anchors.verticalCenter: parent.verticalCenter
              }
              Text {
                textFormat: Text.PlainText
                text: strings.t("dash.download") + "  " + Model.formatBytes(page.controller.trafficDown, true)
                color: page.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                anchors.verticalCenter: parent.verticalCenter
              }
            }

            Row {
              spacing: Style.space(5)
              Rectangle {
                width: Style.space(8)
                height: width
                radius: width / 2
                color: Qt.lighter(page.accent, 1.45)
                anchors.verticalCenter: parent.verticalCenter
              }
              Text {
                textFormat: Text.PlainText
                text: strings.t("dash.upload") + "  " + Model.formatBytes(page.controller.trafficUp, true)
                color: page.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                anchors.verticalCenter: parent.verticalCenter
              }
            }
          }
        }
      }

      // ---- engine setup when needed
      SectionCard {
        visible: page.controller.engineNeedsSetup
        width: parent.width
        title: strings.t("setup.title")
        subtitle: page.controller.needsInstall ? strings.t("setup.engine_missing") : strings.t("setup.cap_missing")
        foreground: page.fg
        accent: page.accent
        highlighted: true

        Row {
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
            verticalPadding: Style.space(5)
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
            verticalPadding: Style.space(5)
            onClicked: page.controller.grantTun()
          }
        }
      }

      // ---- quick actions
      SectionCard {
        width: parent.width
        title: strings.t("dash.quick_title")
        foreground: page.fg
        accent: page.accent

        Row {
          width: parent.width
          spacing: Style.space(8)

          Repeater {
            model: 4

            Button {
              required property int index
              readonly property var keys: ["tools.speed_run", "health.check", "stats.refresh", "action.ip_change"]
              readonly property var busy: [
                page.controller.speedTesting,
                page.controller.healthChecking,
                page.controller.exitInfoLoading,
                page.controller.busyKind === "ip-change"
              ]
              readonly property var icons: ["\u{F0E2E}", "\u{F04C5}", "\u{F0450}", "\u{F0450}"]

              width: (parent.width - 3 * parent.spacing) / 4
              text: busy[index] && index === 0 ? strings.t("tools.speed_running")
                : (busy[index] && index === 3 ? strings.t("action.ip_changing") : strings.t(keys[index]))
              iconText: busy[index] ? "\u{F0772}" : icons[index]
              iconSpinning: busy[index]
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              horizontalPadding: Style.space(5)
              verticalPadding: Style.space(7)
              onClicked: {
                if (index === 0) page.controller.runSpeedTest()
                else if (index === 1) page.controller.checkHealth()
                else if (index === 2) page.controller.fetchExitInfo()
                else page.controller.changeIp()
              }
            }
          }
        }
      }
    }
  }
}
