import QtQuick
import qs.Commons
import qs.Commons as Commons

// Sidebar navigation row with an accent indicator and optional count badge.
Item {
  id: root

  property string text: ""
  property string iconText: ""
  property string badge: ""
  property bool selected: false
  property color foreground: Commons.Color.popups.text
  property color accent: Commons.Color.accent
  signal clicked()

  readonly property color dim: Qt.darker(foreground, 1.45)
  implicitWidth: parent ? parent.width : Style.space(170)
  implicitHeight: Style.space(36)

  Rectangle {
    anchors.fill: parent
    radius: Style.cornerRadius
    color: root.selected ? Style.selectedFillFor(root.foreground, root.accent)
      : mouse.containsMouse ? Style.hoverFillFor(root.foreground, root.accent)
      : "transparent"
    border.color: root.selected ? root.accent : "transparent"
    border.width: root.selected ? Math.max(1, Style.normalBorderWidth) : 0

    Rectangle {
      visible: root.selected
      anchors.left: parent.left
      anchors.leftMargin: Style.space(3)
      anchors.verticalCenter: parent.verticalCenter
      width: Style.space(3)
      height: Style.space(18)
      radius: width / 2
      color: root.accent
    }

    Row {
      anchors.left: parent.left
      anchors.leftMargin: Style.space(11)
      anchors.right: parent.right
      anchors.rightMargin: Style.space(9)
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: root.iconText
        color: root.selected ? root.accent : root.dim
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        anchors.verticalCenter: parent.verticalCenter
      }

      Text {
        textFormat: Text.PlainText
        text: root.text
        color: root.selected ? root.foreground : root.dim
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        font.bold: root.selected
        width: parent.width - (root.iconText !== "" ? parent.children[0].width + parent.spacing : 0)
          - (root.badge !== "" ? navBadge.width + parent.spacing : 0)
        elide: Text.ElideRight
        anchors.verticalCenter: parent.verticalCenter
      }

      Text {
        id: navBadge
        visible: root.badge !== ""
        textFormat: Text.PlainText
        text: root.badge
        color: root.dim
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
        anchors.verticalCenter: parent.verticalCenter
      }
    }

    MouseArea {
      id: mouse
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: root.clicked()
    }
  }
}
