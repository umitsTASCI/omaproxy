import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Compact metric tile used across the dashboard. Clicking is optional.
BorderSurface {
  id: root

  property string label: ""
  property string value: ""
  property string caption: ""
  property string iconText: ""
  property color foreground: Commons.Color.popups.text
  property color accent: Commons.Color.accent
  property color valueColor: foreground
  property bool highlighted: false
  property bool interactive: false
  property string badge: ""
  property bool busy: false
  signal clicked()

  readonly property color dim: Qt.darker(foreground, 1.45)

  implicitWidth: parent ? parent.width : Style.space(140)
  implicitHeight: col.implicitHeight + topPadding + bottomPadding
  height: implicitHeight
  padding: Style.space(11)
  color: highlighted ? Style.selectedFillFor(foreground, accent)
    : mouse.containsMouse && interactive ? Style.hoverFillFor(foreground, accent)
    : Style.normalFillFor(foreground, accent)
  borderSpec: Border.controlSpec(highlighted || (interactive && mouse.containsMouse) ? "focus" : "normal", foreground, accent)
  radius: Style.cornerRadius

  MouseArea {
    id: mouse
    anchors.fill: parent
    enabled: root.interactive
    hoverEnabled: true
    cursorShape: root.interactive ? Qt.PointingHandCursor : Qt.ArrowCursor
    onClicked: root.clicked()
  }

  Column {
    id: col
    x: root.leftPadding
    y: root.topPadding
    width: Math.max(1, root.width - root.leftPadding - root.rightPadding)
    spacing: Style.space(3)

    Row {
      width: parent.width
      spacing: Style.space(5)

      Text {
        visible: root.iconText !== ""
        textFormat: Text.PlainText
        text: root.iconText
        color: root.highlighted ? root.accent : root.dim
        font.family: Style.font.family
        font.pixelSize: Style.font.bodySmall
        anchors.verticalCenter: parent.verticalCenter
      }

      Text {
        textFormat: Text.PlainText
        text: root.label
        color: root.dim
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
        font.bold: true
        width: parent.width - (root.iconText !== "" ? parent.children[0].width + parent.spacing : 0)
          - (root.badge !== "" ? badgeText.width + parent.spacing : 0)
        elide: Text.ElideRight
        anchors.verticalCenter: parent.verticalCenter
      }

      Text {
        id: badgeText
        visible: root.badge !== ""
        textFormat: Text.PlainText
        text: root.badge
        color: root.accent
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
        anchors.verticalCenter: parent.verticalCenter
      }
    }

    Text {
      textFormat: Text.PlainText
      text: root.busy ? "\u2026" : root.value
      color: root.valueColor
      font.family: Style.font.family
      font.pixelSize: Style.font.subtitle
      font.bold: true
      width: parent.width
      elide: Text.ElideRight
    }

    Text {
      visible: root.caption !== ""
      textFormat: Text.PlainText
      text: root.caption
      color: root.dim
      font.family: Style.font.family
      font.pixelSize: Style.font.caption
      width: parent.width
      elide: Text.ElideRight
    }
  }
}
