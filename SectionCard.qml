import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// A theme-aware dashboard panel with an optional heading row and a body slot
// for arbitrary child items. Width follows the parent unless overridden.
BorderSurface {
  id: root

  property string title: ""
  property string subtitle: ""
  property string iconText: ""
  property color foreground: Commons.Color.popups.text
  property color accent: Commons.Color.accent
  property bool highlighted: false

  readonly property color dim: Qt.darker(foreground, 1.45)
  default property alias contentData: body.data

  width: parent ? parent.width : Style.space(320)
  height: outer.implicitHeight + topPadding + bottomPadding
  padding: Style.space(14)
  color: highlighted ? Style.selectedFillFor(foreground, accent)
    : Style.normalFillFor(foreground, accent)
  borderSpec: Border.controlSpec(highlighted ? "focus" : "normal", foreground, accent)
  radius: Style.cornerRadius

  Column {
    id: outer
    x: root.leftPadding
    y: root.topPadding
    width: Math.max(1, root.width - root.leftPadding - root.rightPadding)
    spacing: Style.space(10)

    Row {
      visible: root.title !== "" || root.iconText !== ""
      width: parent.width
      spacing: Style.space(8)

      Text {
        id: sectionIcon
        visible: root.iconText !== ""
        textFormat: Text.PlainText
        text: root.iconText
        color: root.highlighted ? root.accent : root.dim
        font.family: Style.font.family
        font.pixelSize: Style.font.icon
        anchors.verticalCenter: parent.verticalCenter
      }

      Column {
        width: parent.width - (sectionIcon.visible ? sectionIcon.width + parent.spacing : 0)
        spacing: Style.space(1)

        Text {
          textFormat: Text.PlainText
          text: root.title
          color: root.foreground
          font.family: Style.font.family
          font.pixelSize: Style.font.body
          font.bold: true
          width: parent.width
          elide: Text.ElideRight
        }

        Text {
          visible: root.subtitle !== ""
          textFormat: Text.PlainText
          text: root.subtitle
          color: root.dim
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          width: parent.width
          wrapMode: Text.WordWrap
        }
      }
    }

    Item {
      id: body
      width: parent.width
      height: childrenRect.height
      implicitHeight: childrenRect.height
    }
  }
}
