import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Tools tab: speed test, health + exit details, latency probes, live
// connections and the diagnostics snapshot.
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

      // ---- speed test + health row
      Row {
        width: parent.width
        spacing: Style.space(10)

        SectionCard {
          width: (parent.width - parent.spacing) / 2
          title: strings.t("tools.speed_title")
          subtitle: strings.t("tools.speed_desc")
          iconText: "\u{F0E2E}"
          foreground: page.fg
          accent: page.accent
          highlighted: page.controller.speedTesting

          Column {
            width: parent.width
            spacing: Style.space(9)

            Button {
              width: parent.width
              text: page.controller.speedTesting ? strings.t("tools.speed_running") : strings.t("tools.speed_run")
              iconText: page.controller.speedTesting ? "\u{F0772}" : "\u{F0E2E}"
              iconSpinning: page.controller.speedTesting
              enabled: page.controller.connected && !page.controller.speedTesting
              opacity: enabled ? 1 : 0.55
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(7)
              onClicked: page.controller.runSpeedTest()
            }

            Row {
              visible: page.controller.speedResult !== null
              width: parent.width
              spacing: Style.space(8)

              MetricCard {
                width: (parent.width - 2 * parent.spacing) / 3
                label: strings.t("tools.speed_mbps")
                value: page.controller.speedResult ? String(page.controller.speedResult.mbps) : "\u2014"
                caption: "Mbps"
                foreground: page.fg
                accent: page.accent
                highlighted: true
              }

              MetricCard {
                width: (parent.width - 2 * parent.spacing) / 3
                label: strings.t("tools.speed_seconds")
                value: page.controller.speedResult
                  ? strings.t("tools.speed_seconds_value").arg(page.controller.speedResult.seconds) : "\u2014"
                caption: strings.t("tools.speed_bytes") + " " + (page.controller.speedResult
                  ? Model.formatBytes(page.controller.speedResult.bytes) : "\u2014")
                foreground: page.fg
                accent: page.accent
              }

              MetricCard {
                width: (parent.width - 2 * parent.spacing) / 3
                label: strings.t("tools.speed_latency")
                value: page.controller.speedResult ? page.controller.speedResult.latency_ms + " ms" : "\u2014"
                caption: "TTFB"
                foreground: page.fg
                accent: page.accent
              }
            }

            Text {
              visible: page.controller.speedResult === null && !page.controller.speedTesting
              textFormat: Text.PlainText
              text: page.controller.connected ? strings.t("tools.speed_idle") : strings.t("error.not_connected")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }

            Text {
              visible: page.controller.speedError !== ""
              textFormat: Text.PlainText
              text: page.controller.speedError !== ""
                ? strings.t(Model.errorKey(page.controller.speedError)) : ""
              color: page.urgent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }
          }
        }

        SectionCard {
          width: (parent.width - parent.spacing) / 2
          title: strings.t("tools.health_title")
          subtitle: strings.t("tools.health_detail")
          iconText: "\u{F04C5}"
          foreground: page.fg
          accent: page.accent

          Column {
            width: parent.width
            spacing: Style.space(9)

            Row {
              width: parent.width
              spacing: Style.space(8)

              Button {
                width: parent.width - exitButton.width - parent.spacing
                text: page.controller.healthChecking ? strings.t("health.checking") : strings.t("health.check")
                iconText: page.controller.healthChecking ? "\u{F0772}" : "\u{F04C5}"
                iconSpinning: page.controller.healthChecking
                enabled: page.controller.connected && !page.controller.healthChecking
                opacity: enabled ? 1 : 0.55
                bordered: true
                focusable: true
                foreground: page.fg
                accent: page.accent
                fontSize: Style.font.bodySmall
                iconSize: Style.font.bodySmall
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(7)
                onClicked: page.controller.checkHealth()
              }

              Button {
                id: exitButton
                width: Style.space(124)
                text: page.controller.exitInfoLoading ? strings.t("status.working") : strings.t("stats.refresh")
                iconText: page.controller.exitInfoLoading ? "\u{F0772}" : "\u{F0450}"
                iconSpinning: page.controller.exitInfoLoading
                enabled: page.controller.connected && !page.controller.exitInfoLoading
                opacity: enabled ? 1 : 0.55
                bordered: true
                focusable: true
                foreground: page.fg
                accent: page.accent
                fontSize: Style.font.bodySmall
                iconSize: Style.font.bodySmall
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(7)
                onClicked: page.controller.fetchExitInfo()
              }
            }

            BorderSurface {
              width: parent.width
              height: exitCol.implicitHeight + Style.space(18)
              color: page.controller.connected
                ? page.controller.healthHealthy ? Style.selectedFillFor(page.fg, page.accent)
                  : Style.normalFillFor(page.fg, page.accent)
                : Style.normalFillFor(page.fg, page.accent)
              borderSpec: Border.controlSpec(page.controller.healthHealthy && page.controller.connected ? "selected" : "normal",
                page.fg, page.accent)
              radius: Style.cornerRadius

              Column {
                id: exitCol
                x: Style.space(10)
                y: Style.space(9)
                width: parent.width - Style.space(20)
                spacing: Style.space(5)

                Row {
                  width: parent.width
                  spacing: Style.space(6)

                  Rectangle {
                    width: Style.space(8)
                    height: width
                    radius: width / 2
                    color: !page.controller.connected ? page.dim
                      : page.controller.healthChecking || !page.controller.healthChecked ? page.dim
                      : page.controller.healthHealthy ? page.accent : page.urgent
                    anchors.verticalCenter: parent.verticalCenter
                  }

                  Text {
                    textFormat: Text.PlainText
                    text: !page.controller.connected ? strings.t("status.disconnected")
                      : page.controller.healthChecking ? strings.t("health.checking")
                      : !page.controller.healthChecked ? strings.t("tools.health_title")
                      : page.controller.healthHealthy ? strings.t("health.healthy") : strings.t("health.unhealthy")
                    color: page.controller.connected && page.controller.healthChecked && !page.controller.healthHealthy
                      ? page.urgent : page.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    anchors.verticalCenter: parent.verticalCenter
                  }

                  Text {
                    visible: page.controller.healthDetail !== ""
                    textFormat: Text.PlainText
                    text: page.controller.healthDetail
                    color: page.dim
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    width: parent.width - parent.children[0].width - parent.children[1].width - 2 * parent.spacing
                    elide: Text.ElideRight
                    anchors.verticalCenter: parent.verticalCenter
                  }
                }

                Row {
                  width: parent.width
                  spacing: Style.space(14)

                  Text {
                    textFormat: Text.PlainText
                    text: Model.flagEmoji(page.controller.exitInfo ? page.controller.exitInfo.country_code : "")
                      + "  " + page.controller.exitIpLabel
                    color: page.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    width: (parent.width - parent.spacing) / 2
                    elide: Text.ElideRight
                  }

                  Text {
                    textFormat: Text.PlainText
                    text: page.controller.exitLocationLabel
                      + (page.controller.exitIspLabel !== "" ? " \u00B7 " + page.controller.exitIspLabel : "")
                    color: page.dim
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    width: (parent.width - parent.spacing) / 2
                    elide: Text.ElideRight
                  }
                }
              }
            }

            Text {
              textFormat: Text.PlainText
              text: page.controller.healthLatencyLabel !== ""
                ? strings.t("tools.health_latency").arg(page.controller.healthLatencyLabel)
                : strings.t("tools.exit_desc")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }
          }
        }
      }

      // ---- latency probes
      SectionCard {
        width: parent.width
        title: strings.t("tools.ping_title")
        subtitle: strings.t("tools.ping_desc")
        iconText: "\u{F0450}"
        foreground: page.fg
        accent: page.accent

        Row {
          width: parent.width
          spacing: Style.space(8)

          Button {
            text: page.controller.pingingAll ? strings.t("status.working") : strings.t("tools.ping_run")
            iconText: page.controller.pingingAll ? "\u{F0772}" : "\u{F04C5}"
            iconSpinning: page.controller.pingingAll
            enabled: page.controller.profiles.length > 0 && !page.controller.pingingAll
            opacity: enabled ? 1 : 0.55
            selected: true
            focusable: true
            foreground: page.fg
            accent: page.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(9)
            verticalPadding: Style.space(6)
            onClicked: page.controller.pingAllProfiles()
          }

          Text {
            textFormat: Text.PlainText
            text: page.controller.pingSummaryLabel
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width - parent.children[0].width - parent.spacing
            elide: Text.ElideRight
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }

      // ---- live connections
      SectionCard {
        width: parent.width
        title: strings.t("tools.connections_title")
        subtitle: page.controller.connections
          ? strings.t("tools.connections_count").arg(page.controller.connections.active)
              .arg(Model.formatBytes(page.controller.connections.download_total))
              .arg(Model.formatBytes(page.controller.connections.upload_total))
          : ""
        iconText: "\u{F0425}"
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(7)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              text: page.controller.connectionsLoading ? strings.t("status.working")
                : strings.t("tools.connections_refresh")
              iconText: page.controller.connectionsLoading ? "\u{F0772}" : "\u{F0450}"
              iconSpinning: page.controller.connectionsLoading
              enabled: page.controller.connected && !page.controller.connectionsLoading
              opacity: enabled ? 1 : 0.55
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(5)
              onClicked: page.controller.fetchConnections()
            }

            Text {
              textFormat: Text.PlainText
              text: !page.controller.connected ? strings.t("error.not_connected")
                : (page.controller.connections && page.controller.connections.items.length === 0
                  ? strings.t("tools.connections_empty") : "")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width - parent.children[0].width - parent.spacing
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          Row {
            visible: page.controller.connections !== null && page.controller.connections.items.length > 0
            width: parent.width
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              text: strings.t("tools.connections_host")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              width: Math.floor((parent.width - 3 * parent.spacing) * 0.42)
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t("tools.connections_network")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              width: Math.floor((parent.width - 3 * parent.spacing) * 0.10)
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t("tools.connections_down")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              width: Math.floor((parent.width - 3 * parent.spacing) * 0.16)
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t("tools.connections_up")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              width: Math.floor((parent.width - 3 * parent.spacing) * 0.14)
            }

            Text {
              textFormat: Text.PlainText
              text: strings.t("tools.connections_chain")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              width: parent.width - Math.floor((parent.width - 3 * parent.spacing) * 0.42)
                - Math.floor((parent.width - 3 * parent.spacing) * 0.10)
                - Math.floor((parent.width - 3 * parent.spacing) * 0.16)
                - Math.floor((parent.width - 3 * parent.spacing) * 0.14) - 4 * parent.spacing
            }
          }

          Repeater {
            model: page.controller.connections ? page.controller.connections.items : []

            delegate: Rectangle {
              required property var modelData
              readonly property real usable: parent.width - 3 * parent.spacing

              width: parent.width
              height: connRow.implicitHeight + Style.space(10)
              radius: Style.cornerRadius
              color: Style.normalFillFor(page.fg, page.accent)

              Row {
                id: connRow
                x: Style.space(7)
                width: parent.width - Style.space(14)
                anchors.verticalCenter: parent.verticalCenter
                spacing: Style.space(6)

                Column {
                  width: Math.floor((parent.width - 3 * parent.spacing) * 0.42)
                  spacing: Style.space(1)

                  Text {
                    textFormat: Text.PlainText
                    text: modelData.host !== "" ? modelData.host : modelData.destination
                    color: page.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: true
                    width: parent.width
                    elide: Text.ElideRight
                  }

                  Text {
                    visible: modelData.host !== "" && modelData.destination !== ""
                    textFormat: Text.PlainText
                    text: modelData.destination
                    color: page.dim
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    width: parent.width
                    elide: Text.ElideRight
                  }
                }

                Text {
                  textFormat: Text.PlainText
                  text: modelData.network
                  color: page.dim
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: Math.floor((connRow.width - 3 * connRow.spacing) * 0.10)
                  elide: Text.ElideRight
                }

                Text {
                  textFormat: Text.PlainText
                  text: Model.formatBytes(modelData.download)
                  color: page.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: Math.floor((connRow.width - 3 * connRow.spacing) * 0.16)
                  elide: Text.ElideRight
                }

                Text {
                  textFormat: Text.PlainText
                  text: Model.formatBytes(modelData.upload)
                  color: page.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: Math.floor((connRow.width - 3 * connRow.spacing) * 0.14)
                  elide: Text.ElideRight
                }

                Text {
                  textFormat: Text.PlainText
                  text: modelData.chains
                  color: page.dim
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: connRow.width - Math.floor((connRow.width - 3 * connRow.spacing) * 0.42)
                    - Math.floor((connRow.width - 3 * connRow.spacing) * 0.10)
                    - Math.floor((connRow.width - 3 * connRow.spacing) * 0.16)
                    - Math.floor((connRow.width - 3 * connRow.spacing) * 0.14) - 4 * connRow.spacing
                  elide: Text.ElideRight
                }
              }
            }
          }
        }
      }

      // ---- diagnostics
      SectionCard {
        width: parent.width
        title: strings.t("tools.diagnostics_title")
        subtitle: strings.t("tools.diagnostics_desc")
        iconText: "\u{F0672}"
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(7)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              text: page.controller.diagnosticsLoading ? strings.t("status.working")
                : strings.t("tools.diagnostics_run")
              iconText: page.controller.diagnosticsLoading ? "\u{F0772}" : "\u{F0E2E}"
              iconSpinning: page.controller.diagnosticsLoading
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(6)
              onClicked: page.controller.runDiagnostics()
            }

            Button {
              text: strings.t("tools.diagnostics_copy")
              iconText: "\u{F0192}"
              enabled: page.controller.diagnosticsText !== ""
              opacity: enabled ? 1 : 0.55
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(6)
              onClicked: page.controller.copyDiagnostics()
            }
          }

          BorderSurface {
            visible: page.controller.diagnosticsText !== ""
            width: parent.width
            height: Style.space(158)
            color: Style.normalFillFor(page.fg, page.accent)
            borderSpec: Border.controlSpec("normal", page.fg, page.accent)
            radius: Style.cornerRadius

            Flickable {
              id: diagFlick
              x: Style.space(8)
              y: Style.space(8)
              width: parent.width - Style.space(16)
              height: parent.height - Style.space(16)
              contentWidth: Math.max(width, diagText.implicitWidth)
              contentHeight: Math.max(height, diagText.implicitHeight)
              clip: true
              boundsBehavior: Flickable.StopAtBounds

              Text {
                id: diagText
                textFormat: Text.PlainText
                text: page.controller.diagnosticsText
                color: page.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                lineHeight: 1.25
              }
            }
          }
        }
      }
    }
  }
}
