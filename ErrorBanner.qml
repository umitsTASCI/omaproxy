import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Red-tinted message box used for backend errors on both popup pages.
BorderSurface {
  id: root

  property string message: ""
  property string detail: ""

  visible: message !== ""
  width: parent ? parent.width : Style.space(280)
  height: col.implicitHeight + Style.space(16)
  color: Style.normalFillFor(Commons.Color.urgent, Commons.Color.urgent)
  borderSpec: Border.controlSpec("normal", Commons.Color.urgent, Commons.Color.urgent)
  radius: Style.cornerRadius

  Column {
    id: col
    x: Style.space(10)
    width: parent.width - Style.space(20)
    anchors.verticalCenter: parent.verticalCenter
    spacing: Style.space(4)

    Row {
      width: parent.width
      spacing: Style.space(6)

      Text {
        id: alertIcon
        textFormat: Text.PlainText
        text: "\u{F0ECC}"
        color: Commons.Color.urgent
        font.family: Style.font.family
        font.pixelSize: Style.font.body
      }

      Text {
        textFormat: Text.PlainText
        text: root.message
        color: Commons.Color.urgent
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        font.bold: true
        width: parent.width - alertIcon.width - parent.spacing
        wrapMode: Text.WordWrap
      }
    }

    Text {
      visible: root.detail !== ""
      textFormat: Text.PlainText
      text: root.detail
      color: Qt.darker(Commons.Color.popups.text, 1.2)
      font.family: Style.font.family
      font.pixelSize: Style.font.caption
      width: parent.width
      wrapMode: Text.WordWrap
      maximumLineCount: 6
      elide: Text.ElideRight
    }
  }
}
