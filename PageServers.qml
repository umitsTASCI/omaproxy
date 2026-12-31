import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Server list: search, group filter, sorting, latency tests and row actions.
Item {
  id: page

  property var controller: null

  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: Commons.Color.urgent

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  readonly property var sortOptions: [
    { value: "favorites", label: strings.t("sort.favorites") },
    { value: "name", label: strings.t("sort.name") },
    { value: "protocol", label: strings.t("sort.protocol") },
    { value: "latency", label: strings.t("sort.latency") }
  ]

  readonly property var groupOptions: {
    var options = [
      { value: "", label: strings.t("groups.all") },
      { value: "#none", label: strings.t("groups.none") }
    ]
    var seen = {}
    var list = page.controller ? page.controller.profiles : []
    for (var i = 0; i < list.length; i++) {
      var group = typeof list[i].group === "string" ? list[i].group : ""
      if (group !== "" && !seen[group]) {
        seen[group] = true
        options.push({ value: group, label: group })
      }
    }
    return options
  }

  Connections {
    target: page.controller
    function onSearchQueryChanged() {
      if (page.controller.searchQuery === "" && searchField.text !== "") searchField.text = ""
    }
  }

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
      spacing: Style.space(11)

      // ---- search, group and sort
      Row {
        width: parent.width
        spacing: Style.space(8)

        TextField {
          id: searchField
          width: parent.width - groupBox.width - sortBox.width - 2 * parent.spacing
          foreground: page.fg
          accent: page.accent
          placeholderText: strings.t("servers.search")
          maximumLength: 64
          onTextEdited: page.controller.setSearchQuery(text)
          onAccepted: page.controller.setSearchQuery(text)
        }

        Column {
          id: groupBox
          width: Style.space(138)
          spacing: Style.space(3)

          FormLabel { text: strings.t("servers.group_filter"); width: parent.width }

          BoundDropdown {
            width: parent.width
            showLabel: false
            modelValue: page.controller.groupFilter
            options: page.groupOptions
            foreground: page.fg
            background: Commons.Color.popups.background
            popupBorder: Commons.Color.popups.border
            accent: page.accent
            fontFamily: Style.font.family
            onChanged: function (value) { page.controller.setGroupFilter(value) }
          }
        }

        Column {
          id: sortBox
          width: Style.space(148)
          spacing: Style.space(3)

          FormLabel { text: strings.t("servers.sort"); width: parent.width }

          BoundDropdown {
            width: parent.width
            showLabel: false
            modelValue: page.controller.sortMode
            options: page.sortOptions
            foreground: page.fg
            background: Commons.Color.popups.background
            popupBorder: Commons.Color.popups.border
            accent: page.accent
            fontFamily: Style.font.family
            onChanged: function (value) { page.controller.setSortMode(value) }
          }
        }
      }

      // ---- list toolbar
      Row {
        width: parent.width
        spacing: Style.space(6)

        Text {
          textFormat: Text.PlainText
          text: page.controller.profiles.length > 0
            ? strings.t("servers.showing").arg(page.controller.filteredProfiles.length).arg(page.controller.profiles.length)
            : strings.t("servers.empty_title")
          color: page.dim
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          width: parent.width - testAllButton.width - manualButton.width - 2 * parent.spacing
          elide: Text.ElideRight
          anchors.verticalCenter: parent.verticalCenter
        }

        Button {
          id: testAllButton
          text: strings.t("servers.test_all")
          iconText: page.controller.testAllBusy ? "\u{F0772}" : "\u{F04C5}"
          iconSpinning: page.controller.testAllBusy
          bordered: true
          focusable: true
          foreground: page.fg
          accent: page.accent
          fontSize: Style.font.caption
          iconSize: Style.font.caption
          horizontalPadding: Style.space(8)
          verticalPadding: Style.space(5)
          onClicked: page.controller.testAllProfiles()
        }

        Button {
          id: manualButton
          text: strings.t("servers.add_manual")
          iconText: "\u{F0415}"
          selected: true
          bordered: false
          focusable: true
          foreground: page.fg
          accent: page.accent
          fontSize: Style.font.caption
          iconSize: Style.font.caption
          horizontalPadding: Style.space(9)
          verticalPadding: Style.space(5)
          onClicked: page.controller.openNewProfile()
        }
      }

      // ---- empty state
      BorderSurface {
        visible: page.controller.profiles.length === 0
        width: parent.width
        height: emptyCol.implicitHeight + Style.space(24)
        color: Style.normalFillFor(page.fg, page.accent)
        borderSpec: Border.controlSpec("normal", page.fg, page.accent)
        radius: Style.cornerRadius

        Column {
          id: emptyCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.margins: Style.space(12)
          spacing: Style.space(4)

          Text {
            textFormat: Text.PlainText
            text: strings.t("servers.empty_title")
            color: page.fg
            font.family: Style.font.family
            font.pixelSize: Style.font.body
            font.bold: true
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("servers.empty_body")
            color: page.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }
        }
      }

      // ---- no matches
      BorderSurface {
        visible: page.controller.profiles.length > 0 && page.controller.filteredProfiles.length === 0
        width: parent.width
        height: noMatchText.implicitHeight + Style.space(20)
        color: Style.normalFillFor(page.fg, page.accent)
        borderSpec: Border.controlSpec("normal", page.fg, page.accent)
        radius: Style.cornerRadius

        Text {
          id: noMatchText
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.margins: Style.space(12)
          textFormat: Text.PlainText
          text: strings.t("servers.no_match")
          color: page.dim
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          wrapMode: Text.WordWrap
        }
      }

      // ---- server rows
      Repeater {
        model: page.controller.filteredProfiles

        delegate: Column {
          id: rowWrap
          required property var modelData
          readonly property string profId: modelData.id
          readonly property bool isActive: modelData.id === page.controller.activeProfileId
          readonly property bool isChain: page.controller.chainActive && modelData.id === page.controller.chainProfileId
          readonly property bool isConnected: page.controller.connected
            && (page.controller.runState.profile_id === modelData.id
              || page.controller.runState.chain_profile_id === modelData.id)

          width: parent ? parent.width : 0
          spacing: Style.space(4)

          BorderSurface {
            width: parent.width
            height: rowInner.implicitHeight + Style.space(14)
            color: rowMouse.containsMouse ? Style.hoverFillFor(page.fg, page.accent)
              : rowWrap.isConnected ? Style.selectedFillFor(page.fg, page.accent)
              : (rowWrap.isActive || rowWrap.isChain) ? Style.normalFillFor(page.fg, page.accent)
              : "transparent"
            borderSpec: (rowWrap.isActive || rowWrap.isChain || rowMouse.containsMouse)
              ? Border.controlSpec(rowWrap.isActive || rowWrap.isChain ? "selected" : "hover-cursor", page.fg, page.accent)
              : Border.none()
            radius: Style.cornerRadius

            MouseArea {
              id: rowMouse
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: page.controller.selectProfile(rowWrap.profId)
            }

            Row {
              id: rowInner
              anchors.left: parent.left
              anchors.leftMargin: Style.space(9)
              anchors.right: parent.right
              anchors.rightMargin: Style.space(6)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(8)

              Rectangle {
                width: Style.space(4)
                height: Style.space(32)
                radius: width / 2
                color: rowWrap.isConnected ? page.accent
                  : (rowWrap.isActive || rowWrap.isChain) ? page.dim : "transparent"
                anchors.verticalCenter: parent.verticalCenter
              }

              Column {
                width: parent.width - Style.space(4) - actions.width - 2 * parent.spacing
                spacing: Style.space(2)
                anchors.verticalCenter: parent.verticalCenter

                Row {
                  width: parent.width
                  spacing: Style.space(5)

                  Text {
                    textFormat: Text.PlainText
                    text: rowWrap.modelData.name
                    color: page.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.body
                    font.bold: rowWrap.isActive || rowWrap.isChain || rowWrap.isConnected
                    width: Math.min(implicitWidth, parent.width - nameBadges.width - parent.spacing)
                    elide: Text.ElideRight
                    anchors.verticalCenter: parent.verticalCenter
                  }

                  Row {
                    id: nameBadges
                    spacing: Style.space(4)
                    anchors.verticalCenter: parent.verticalCenter

                    Badge {
                      text: Model.protocolLabel(rowWrap.modelData.type)
                      tint: page.accent
                      foreground: page.fg
                    }

                    Badge {
                      visible: typeof rowWrap.modelData.group === "string" && rowWrap.modelData.group !== ""
                      text: typeof rowWrap.modelData.group === "string" ? rowWrap.modelData.group : ""
                      tint: page.fg
                      foreground: page.fg
                    }

                    Badge {
                      visible: page.controller.chainActive && (rowWrap.isActive || rowWrap.isChain)
                      text: rowWrap.isChain ? strings.t("chain.second_tag") : strings.t("chain.first_tag")
                      tint: page.accent
                      foreground: page.fg
                    }

                    Badge {
                      visible: rowWrap.isConnected
                      text: strings.t("servers.connected")
                      tint: page.accent
                      foreground: page.fg
                      solid: true
                    }
                  }
                }

                Row {
                  width: parent.width
                  spacing: Style.space(8)

                  Text {
                    textFormat: Text.PlainText
                    text: Model.profileSubtitle(rowWrap.modelData)
                    color: page.dim
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    width: Math.min(implicitWidth, parent.width - latencyText.width - parent.spacing)
                    elide: Text.ElideRight
                    anchors.verticalCenter: parent.verticalCenter
                  }

                  Text {
                    id: latencyText
                    visible: page.controller.latencyLabel(rowWrap.profId) !== ""
                    textFormat: Text.PlainText
                    text: page.controller.testingId === rowWrap.profId
                      ? strings.t("status.working") : page.controller.latencyLabel(rowWrap.profId)
                    color: page.controller.latencyColor(rowWrap.profId)
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    anchors.verticalCenter: parent.verticalCenter
                  }
                }
              }

              Row {
                id: actions
                spacing: Style.space(1)
                anchors.verticalCenter: parent.verticalCenter

                Button {
                  text: rowWrap.modelData.favorite === true ? "\u2605" : "\u2606"
                  tooltipText: rowWrap.modelData.favorite === true
                    ? strings.t("servers.unfavorite").arg(rowWrap.modelData.name)
                    : strings.t("servers.favorite").arg(rowWrap.modelData.name)
                  foreground: rowWrap.modelData.favorite === true ? page.accent : page.dim
                  accent: page.accent
                  fontSize: Style.font.body
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(4)
                  onClicked: page.controller.toggleFavorite(rowWrap.profId)
                }

                Button {
                  iconText: page.controller.testingId === rowWrap.profId ? "\u{F0772}" : "\u{F04C5}"
                  iconSpinning: page.controller.testingId === rowWrap.profId
                  tooltipText: page.controller.latencyTooltip(rowWrap.profId)
                  foreground: page.controller.latencyColor(rowWrap.profId)
                  accent: page.accent
                  fontSize: Style.font.caption
                  iconSize: Style.font.caption
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(4)
                  onClicked: page.controller.testProfile(rowWrap.profId)
                }

                Button {
                  text: "\u29C9"
                  tooltipText: strings.t("servers.duplicate").arg(rowWrap.modelData.name)
                  foreground: page.fg
                  accent: page.accent
                  fontSize: Style.font.caption
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(4)
                  onClicked: page.controller.duplicateProfile(rowWrap.profId)
                }

                Button {
                  iconText: "\u{F0192}"
                  tooltipText: strings.t("servers.copy_link").arg(rowWrap.modelData.name)
                  foreground: page.fg
                  accent: page.accent
                  fontSize: Style.font.body
                  iconSize: Style.font.body
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(4)
                  onClicked: page.controller.copyShareLink(rowWrap.profId)
                }

                Button {
                  iconText: "\u{F03EB}"
                  tooltipText: strings.t("servers.edit").arg(rowWrap.modelData.name)
                  foreground: page.fg
                  accent: page.accent
                  fontSize: Style.font.body
                  iconSize: Style.font.body
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(4)
                  onClicked: page.controller.openEditProfile(rowWrap.modelData)
                }

                Button {
                  iconText: "\u{F01B4}"
                  tooltipText: strings.t("servers.delete").arg(rowWrap.modelData.name)
                  foreground: page.fg
                  accent: page.accent
                  fontSize: Style.font.body
                  iconSize: Style.font.body
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(4)
                  onClicked: {
                    if (page.controller.deleteConfirmId === rowWrap.profId) page.controller.deleteConfirmId = ""
                    else page.controller.deleteConfirmId = rowWrap.profId
                  }
                }
              }
            }
          }

          // ---- inline delete confirmation
          BorderSurface {
            visible: page.controller.deleteConfirmId === rowWrap.profId
            width: parent.width
            height: confirmRow.implicitHeight + Style.space(12)
            color: Style.normalFillFor(page.urgent, page.urgent)
            borderSpec: Border.controlSpec("normal", page.urgent, page.urgent)
            radius: Style.cornerRadius

            Row {
              id: confirmRow
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.margins: Style.space(10)
              spacing: Style.space(6)

              Text {
                textFormat: Text.PlainText
                text: strings.t("servers.delete_confirm").arg(rowWrap.modelData.name)
                color: page.urgent
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
                width: parent.width - confirmCancel.width - confirmDelete.width - 2 * parent.spacing
                elide: Text.ElideRight
                anchors.verticalCenter: parent.verticalCenter
              }

              Button {
                id: confirmCancel
                text: strings.t("servers.cancel")
                foreground: page.fg
                accent: page.accent
                fontSize: Style.font.caption
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(4)
                anchors.verticalCenter: parent.verticalCenter
                onClicked: page.controller.deleteConfirmId = ""
              }

              Button {
                id: confirmDelete
                text: page.controller.busyKind === "delete-profile" ? strings.t("status.working") : strings.t("servers.confirm_delete")
                selected: true
                foreground: page.urgent
                accent: page.urgent
                fontSize: Style.font.caption
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(4)
                anchors.verticalCenter: parent.verticalCenter
                onClicked: page.controller.deleteProfile(rowWrap.profId)
              }
            }
          }
        }
      }
    }
  }
}
