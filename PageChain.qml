import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Two-hop chain editor: pick the entry and exit servers, inspect the active
// route, swap hops or add the second hop straight from a clipboard link.
Item {
  id: page

  property var controller: null

  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent

  readonly property var firstHopOptions: {
    var opts = []
    var list = page.controller ? page.controller.profiles : []
    for (var i = 0; i < list.length; i++)
      opts.push({ value: list[i].id, label: list[i].name })
    if (opts.length === 0) opts.push({ value: "", label: strings.t("chain.off") })
    return opts
  }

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

      // ---- not enough servers
      BorderSurface {
        visible: page.controller.profiles.length < 2
        width: parent.width
        height: needCol.implicitHeight + Style.space(24)
        color: Style.normalFillFor(page.fg, page.accent)
        borderSpec: Border.controlSpec("normal", page.fg, page.accent)
        radius: Style.cornerRadius

        Column {
          id: needCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.margins: Style.space(12)
          spacing: Style.space(4)

          Text {
            textFormat: Text.PlainText
            text: strings.t("chain.title")
            color: page.fg
            font.family: Style.font.family
            font.pixelSize: Style.font.body
            font.bold: true
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("chain.need_servers")
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }
        }
      }

      // ---- hop selectors
      SectionCard {
        visible: page.controller.profiles.length >= 2
        width: parent.width
        title: strings.t("chain.title")
        subtitle: strings.t("chain.desc")
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(10)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Column {
              width: (parent.width - arrowGlyph.width - 2 * parent.spacing) / 2
              spacing: Style.space(4)

              FormLabel { text: strings.t("chain.first_hop"); width: parent.width }

              BoundDropdown {
                width: parent.width
                showLabel: false
                modelValue: page.controller.activeProfileId
                options: page.firstHopOptions
                foreground: page.fg
                background: Commons.Color.popups.background
                popupBorder: Commons.Color.popups.border
                accent: page.accent
                fontFamily: Style.font.family
                onChanged: function (value) { page.controller.selectProfile(value) }
              }
            }

            Text {
              id: arrowGlyph
              textFormat: Text.PlainText
              text: "\u2192"
              color: page.controller.chainActive ? page.accent : page.dim
              font.family: Style.font.family
              font.pixelSize: Style.font.iconLarge
              anchors.verticalCenter: parent.verticalCenter
            }

            Column {
              width: (parent.width - arrowGlyph.width - 2 * parent.spacing) / 2
              spacing: Style.space(4)

              FormLabel { text: strings.t("chain.second"); width: parent.width }

              BoundDropdown {
                width: parent.width
                showLabel: false
                modelValue: page.controller.chainProfileId
                options: page.controller.chainOptions
                foreground: page.fg
                background: Commons.Color.popups.background
                popupBorder: Commons.Color.popups.border
                accent: page.accent
                fontFamily: Style.font.family
                onChanged: function (value) { page.controller.setChain(value) }
              }
            }
          }

          // ---- active route visual
          BorderSurface {
            visible: page.controller.chainActive
            width: parent.width
            height: flowRow.implicitHeight + Style.space(18)
            color: Style.selectedFillFor(page.fg, page.accent)
            borderSpec: Border.controlSpec("selected", page.fg, page.accent)
            radius: Style.cornerRadius

            Row {
              id: flowRow
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.margins: Style.space(9)
              spacing: Style.space(10)

              Column {
                id: flowFirst
                width: Math.floor((parent.width - flowArrow.width - swapButton.width - 3 * parent.spacing) * 0.45)
                spacing: Style.space(2)
                anchors.verticalCenter: parent.verticalCenter

                Badge {
                  text: strings.t("chain.first_tag")
                  tint: page.accent
                  foreground: page.fg
                }

                Text {
                  textFormat: Text.PlainText
                  text: page.controller.activeProfile ? page.controller.activeProfile.name : ""
                  color: page.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.body
                  font.bold: true
                  width: parent.width
                  elide: Text.ElideRight
                }

                Text {
                  textFormat: Text.PlainText
                  text: page.controller.activeProfile ? Model.profileSubtitle(page.controller.activeProfile) : ""
                  color: page.dim
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: parent.width
                  elide: Text.ElideRight
                }
              }

              Text {
                id: flowArrow
                textFormat: Text.PlainText
                text: "\u2192"
                color: page.accent
                font.family: Style.font.family
                font.pixelSize: Style.font.iconLarge
                anchors.verticalCenter: parent.verticalCenter
              }

              Column {
                width: parent.width - flowFirst.width - flowArrow.width - swapButton.width - 3 * parent.spacing
                spacing: Style.space(2)
                anchors.verticalCenter: parent.verticalCenter

                Badge {
                  text: strings.t("chain.second_tag")
                  tint: page.accent
                  foreground: page.fg
                }

                Text {
                  textFormat: Text.PlainText
                  text: page.controller.chainProfile ? page.controller.chainProfile.name : ""
                  color: page.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.body
                  font.bold: true
                  width: parent.width
                  elide: Text.ElideRight
                }

                Text {
                  textFormat: Text.PlainText
                  text: page.controller.chainProfile ? Model.profileSubtitle(page.controller.chainProfile) : ""
                  color: page.dim
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  width: parent.width
                  elide: Text.ElideRight
                }
              }

              Button {
                id: swapButton
                text: strings.t("chain.swap")
                iconText: page.controller.busyKind === "chain-swap" ? "\u{F0772}" : "\u{F0450}"
                iconSpinning: page.controller.busyKind === "chain-swap"
                bordered: true
                focusable: true
                foreground: page.fg
                accent: page.accent
                fontSize: Style.font.caption
                iconSize: Style.font.caption
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(5)
                anchors.verticalCenter: parent.verticalCenter
                onClicked: page.controller.swapChain()
              }
            }
          }

          Text {
            textFormat: Text.PlainText
            text: page.controller.chainActive
              ? strings.t("chain.active_desc").arg(page.controller.activeProfile ? page.controller.activeProfile.name : "")
                  .arg(page.controller.chainProfile ? page.controller.chainProfile.name : "")
              : strings.t("chain.desc")
            color: page.controller.chainActive ? page.accent : page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }

          Button {
            width: parent.width
            text: page.controller.busyKind === "clipboard-chain" ? strings.t("status.working") : strings.t("chain.clipboard")
            iconText: page.controller.busyKind === "clipboard-chain" ? "\u{F0772}" : "\u{F0192}"
            iconSpinning: page.controller.busyKind === "clipboard-chain"
            bordered: true
            focusable: true
            foreground: page.fg
            accent: page.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(6)
            tooltipText: strings.t("chain.clipboard_tip")
            onClicked: page.controller.chainFromClipboard()
          }
        }
      }
    }
  }
}
