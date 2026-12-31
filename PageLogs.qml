import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Logs tab: recent sing-box output with refresh and copy actions.
Item {
  id: page

  property var controller: null

  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: Commons.Color.urgent

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  readonly property string displayText: page.controller.logsText !== ""
    ? page.controller.logsText : page.controller.logTail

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

      SectionCard {
        width: parent.width
        title: strings.t("logs.title")
        subtitle: strings.t("logs.lines")
        iconText: "\u{F0F4}"
        foreground: page.fg
        accent: page.accent
        highlighted: page.controller.busyKind === "logs"

        Column {
          width: parent.width
          spacing: Style.space(8)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              text: page.controller.logsLoading ? strings.t("status.working") : strings.t("logs.refresh")
              iconText: page.controller.logsLoading ? "\u{F0772}" : "\u{F0450}"
              iconSpinning: page.controller.logsLoading
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(6)
              onClicked: page.controller.runLogs()
            }

            Button {
              text: strings.t("logs.copy")
              iconText: "\u{F0192}"
              enabled: page.displayText !== ""
              opacity: enabled ? 1 : 0.55
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(6)
              onClicked: page.controller.copyLogs()
            }

            Text {
              textFormat: Text.PlainText
              text: page.controller.runState.error !== ""
                ? strings.t(Model.errorKey(page.controller.runState.error)).slice(0, 80) : ""
              color: page.urgent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width - parent.children[0].width - parent.children[1].width - 2 * parent.spacing
              elide: Text.ElideRight
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          BorderSurface {
            width: parent.width
            height: Style.space(360)
            color: Style.normalFillFor(page.fg, page.accent)
            borderSpec: Border.controlSpec("normal", page.fg, page.accent)
            radius: Style.cornerRadius

            Text {
              visible: page.displayText === ""
              anchors.centerIn: parent
              width: parent.width - Style.space(24)
              textFormat: Text.PlainText
              text: strings.t("logs.empty")
              color: page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              horizontalAlignment: Text.AlignHCenter
              wrapMode: Text.WordWrap
            }

            Flickable {
              id: logFlick
              visible: page.displayText !== ""
              x: Style.space(9)
              y: Style.space(9)
              width: parent.width - Style.space(18)
              height: parent.height - Style.space(18)
              contentWidth: Math.max(width, logText.implicitWidth)
              contentHeight: Math.max(height, logText.implicitHeight)
              clip: true
              boundsBehavior: Flickable.StopAtBounds

              Text {
                id: logText
                textFormat: Text.PlainText
                text: page.displayText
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

  function scrollToEnd() {
    logFlick.contentY = Math.max(0, logFlick.contentHeight - logFlick.height)
  }
}
