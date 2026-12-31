import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Small rounded tag for protocols, groups, states and counts.
Rectangle {
  id: root

  property string text: ""
  property color foreground: Commons.Color.popups.text
  property color tint: Commons.Color.accent
  property bool solid: false

  implicitWidth: label.implicitWidth + Style.space(12)
  implicitHeight: label.implicitHeight + Style.space(4)
  width: implicitWidth
  height: implicitHeight
  radius: height / 2
  color: root.solid ? root.tint : Style.normalFillFor(root.foreground, root.tint)
  border.color: root.solid ? "transparent" : Style.normalBorderFor(root.foreground, root.tint)
  border.width: 1
  visible: root.text !== ""

  Text {
    id: label
    anchors.centerIn: parent
    textFormat: Text.PlainText
    text: root.text
    color: root.solid ? Commons.Color.popups.background : root.tint
    font.family: Style.font.family
    font.pixelSize: Style.font.caption
    font.bold: true
  }
}
