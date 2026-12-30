import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Compact labeled switch row for popup forms. The caller owns the value and
// flips it in response to toggled().
Item {
  id: root

  property string label: ""
  property string description: ""
  property bool checked: false
  property bool switchEnabled: true
  readonly property color fg: Commons.Color.popups.text
  readonly property color accent: Commons.Color.accent

  signal toggled()

  implicitWidth: parent ? parent.width : Style.space(280)
  implicitHeight: row.implicitHeight

  Row {
    id: row
    width: parent.width
    spacing: Style.space(8)

    Column {
      width: parent.width - sw.width - parent.spacing
      spacing: Style.space(2)

      Text {
        textFormat: Text.PlainText
        text: root.label
        color: root.fg
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        width: parent.width
        wrapMode: Text.WordWrap
      }

      Text {
        textFormat: Text.PlainText
        visible: root.description !== ""
        text: root.description
        color: Qt.darker(root.fg, 1.45)
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
        width: parent.width
        wrapMode: Text.WordWrap
      }
    }

    ToggleSwitch {
      id: sw
      anchors.verticalCenter: parent.verticalCenter
      checked: root.checked
      interactive: root.switchEnabled
      foreground: root.fg
      accent: root.accent
      onToggled: root.toggled()
    }
  }
}
