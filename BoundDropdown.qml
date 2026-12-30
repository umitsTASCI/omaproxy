import QtQuick
import qs.Ui

// Dropdown keeps its own `value` when the user picks a row, which breaks a
// plain `value: model.value` binding. This wrapper re-applies the model value
// through a Binding so the parent stays the single source of truth.
Dropdown {
  id: box

  property string modelValue: ""

  Binding {
    target: box
    property: "value"
    value: box.modelValue
    restoreMode: Binding.RestoreNone
  }
}
