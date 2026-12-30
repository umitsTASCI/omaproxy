import QtQuick
import qs.Commons
import qs.Commons as Commons

Text {
  textFormat: Text.PlainText
  color: Qt.darker(Commons.Color.popups.text, 1.4)
  font.family: Style.font.family
  font.pixelSize: Style.font.caption
  font.bold: true
  elide: Text.ElideRight
}
