import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Share link, subscription and backup tools.
Item {
  id: page

  property var controller: null

  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Qt.darker(fg, 1.45)
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: Commons.Color.urgent

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  readonly property var backupModeOptions: [
    { value: "merge", label: strings.t("backup.mode_merge") },
    { value: "replace", label: strings.t("backup.mode_replace") }
  ]

  Connections {
    target: page.controller
    function onLinkAddsChanged() { linkField.text = "" }
    function onSubImportsChanged() { subField.text = "" }
    function onBackupImportsChanged() { backupField.text = "" }
  }

  function pasteBackup() {
    var raw = ""
    try { raw = String(Quickshell.clipboardText || "") } catch (e) { raw = "" }
    raw = raw.trim().slice(0, 2000000)
    if (raw !== "") backupField.text = raw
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
      spacing: Style.space(12)

      // ---- share link
      SectionCard {
        width: parent.width
        title: strings.t("link.section")
        subtitle: strings.t("link.hint")
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(8)

          Row {
            width: parent.width
            spacing: Style.space(6)

            TextField {
              id: linkField
              width: parent.width - pasteConnectButton.width - addLinkButton.width - 2 * parent.spacing
              foreground: page.fg
              accent: page.accent
              placeholderText: strings.t("link.placeholder")
              maximumLength: 8192
              onTextEdited: page.controller.notice = ""
              onAccepted: page.controller.addLink(linkField.text)
            }

            Button {
              id: pasteConnectButton
              text: page.controller.busyKind === "clipboard-connect"
                ? strings.t("status.working") : strings.t("link.clipboard")
              iconText: page.controller.busyKind === "clipboard-connect" ? "\u{F0772}" : "\u{F0192}"
              iconSpinning: page.controller.busyKind === "clipboard-connect"
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(6)
              onClicked: page.controller.clipboardProxyConnect()
            }

            Button {
              id: addLinkButton
              text: page.controller.busyKind === "add-link" ? strings.t("status.working") : strings.t("link.add")
              iconText: page.controller.busyKind === "add-link" ? "\u{F0772}" : "\u{F0415}"
              iconSpinning: page.controller.busyKind === "add-link"
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(6)
              onClicked: page.controller.addLink(linkField.text)
            }
          }
        }
      }

      // ---- subscription
      SectionCard {
        width: parent.width
        title: strings.t("sub.title")
        subtitle: strings.t("sub.hint")
        foreground: page.fg
        accent: page.accent

        Row {
          width: parent.width
          spacing: Style.space(6)

          TextField {
            id: subField
            width: parent.width - subButton.width - parent.spacing
            foreground: page.fg
            accent: page.accent
            placeholderText: strings.t("sub.placeholder")
            maximumLength: 2048
            onTextEdited: page.controller.notice = ""
            onAccepted: page.controller.addSubscription(subField.text)
          }

          Button {
            id: subButton
            text: page.controller.busyKind === "import-sub" ? strings.t("status.working") : strings.t("sub.add")
            iconText: page.controller.busyKind === "import-sub" ? "\u{F0772}" : "\u{F0E2E}"
            iconSpinning: page.controller.busyKind === "import-sub"
            bordered: true
            focusable: true
            foreground: page.fg
            accent: page.accent
            fontSize: Style.font.bodySmall
            iconSize: Style.font.bodySmall
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(6)
            onClicked: page.controller.addSubscription(subField.text)
          }
        }
      }

      // ---- backup & restore
      SectionCard {
        width: parent.width
        title: strings.t("backup.title")
        subtitle: strings.t("backup.desc")
        foreground: page.fg
        accent: page.accent

        Column {
          width: parent.width
          spacing: Style.space(9)

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              text: page.controller.backupExporting ? strings.t("backup.exporting") : strings.t("backup.export")
              iconText: page.controller.backupExporting ? "\u{F0772}" : "\u{F0E2E}"
              iconSpinning: page.controller.backupExporting
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(6)
              onClicked: page.controller.runBackupExport()
            }

            Button {
              text: strings.t("backup.copy")
              iconText: "\u{F0192}"
              enabled: page.controller.backupExport !== ""
              opacity: enabled ? 1 : 0.5
              bordered: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(6)
              tooltipText: strings.t("backup.copy_tip")
              onClicked: page.controller.copyBackup()
            }

            Text {
              visible: page.controller.backupExport !== ""
              textFormat: Text.PlainText
              text: page.controller.backupExport !== ""
                ? strings.t("backup.ready").arg(page.controller.backupExportCount).arg(page.controller.backupExport.length)
                : ""
              color: page.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              width: parent.width - parent.children[0].width - parent.children[1].width - 2 * parent.spacing
              elide: Text.ElideRight
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          Rectangle {
            width: parent.width
            height: 1
            color: Style.normalBorderFor(page.fg, page.accent)
          }

          Row {
            width: parent.width
            spacing: Style.space(8)

            Column {
              width: Style.space(190)
              spacing: Style.space(3)

              FormLabel { text: strings.t("backup.mode"); width: parent.width }

              BoundDropdown {
                width: parent.width
                showLabel: false
                modelValue: page.controller.backupImportMode
                options: page.backupModeOptions
                foreground: page.fg
                background: Commons.Color.popups.background
                popupBorder: Commons.Color.popups.border
                accent: page.accent
                fontFamily: Style.font.family
                onChanged: function (value) { page.controller.setBackupImportMode(value) }
              }
            }

            Column {
              width: parent.width - parent.children[0].width - parent.spacing
              spacing: Style.space(3)

              FormLabel { text: strings.t("backup.placeholder"); width: parent.width; elide: Text.ElideRight }

              Row {
                width: parent.width
                spacing: Style.space(6)

                TextField {
                  id: backupField
                  width: parent.width - pasteBackupButton.width - parent.spacing
                  foreground: page.fg
                  accent: page.accent
                  placeholderText: strings.t("backup.placeholder")
                  maximumLength: 2000000
                  onTextEdited: page.controller.notice = ""
                }

                Button {
                  id: pasteBackupButton
                  text: strings.t("backup.paste")
                  iconText: "\u{F0192}"
                  bordered: true
                  focusable: true
                  foreground: page.fg
                  accent: page.accent
                  fontSize: Style.font.caption
                  iconSize: Style.font.caption
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(5)
                  onClicked: page.pasteBackup()
                }
              }
            }
          }

          Text {
            visible: page.controller.backupImportMode === "replace"
            textFormat: Text.PlainText
            text: strings.t("backup.replace_warn")
            color: page.urgent
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            width: parent.width
            wrapMode: Text.WordWrap
          }

          Row {
            width: parent.width
            spacing: Style.space(8)

            Button {
              text: page.controller.backupImporting ? strings.t("backup.importing") : strings.t("backup.import")
              iconText: page.controller.backupImporting ? "\u{F0772}" : "\u{F0E2E}"
              iconSpinning: page.controller.backupImporting
              selected: true
              focusable: true
              foreground: page.fg
              accent: page.accent
              fontSize: Style.font.bodySmall
              iconSize: Style.font.bodySmall
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(6)
              onClicked: page.controller.importBackup(backupField.text)
            }
          }
        }
      }
    }
  }
}
