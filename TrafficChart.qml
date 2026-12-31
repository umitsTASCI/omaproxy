import QtQuick
import qs.Commons
import qs.Commons as Commons

// Small two-series line chart for live download/upload throughput. Canvas
// avoids pulling a charting module into the plugin.
Item {
  id: root

  property var downSeries: []
  property var upSeries: []
  property color foreground: Commons.Color.popups.text
  property color accent: Commons.Color.accent
  property color uploadColor: Qt.lighter(Commons.Color.accent, 1.45)

  readonly property color gridColor: Style.normalBorderFor(foreground, accent, Commons.Color.urgent)

  onDownSeriesChanged: canvas.requestPaint()
  onUpSeriesChanged: canvas.requestPaint()
  onWidthChanged: canvas.requestPaint()
  onHeightChanged: canvas.requestPaint()
  onAccentChanged: canvas.requestPaint()
  onUploadColorChanged: canvas.requestPaint()
  onForegroundChanged: canvas.requestPaint()

  Canvas {
    id: canvas
    anchors.fill: parent
    antialiasing: true

    function seriesMax(a, b) {
      var peak = 1
      for (var i = 0; i < a.length; i++) if (typeof a[i] === "number" && a[i] > peak) peak = a[i]
      for (var j = 0; j < b.length; j++) if (typeof b[j] === "number" && b[j] > peak) peak = b[j]
      return peak
    }

    function drawSeries(ctx, series, color, maxValue, top, usable, width) {
      if (!series || series.length === 0) return
      var count = series.length
      var step = count > 1 ? width / (count - 1) : width
      function point(index, value) {
        var x = index * step
        var ratio = Math.max(0, Math.min(1, Number(value || 0) / maxValue))
        var y = top + usable - ratio * usable
        return { x: x, y: y }
      }
      // area fill under the line
      ctx.beginPath()
      var first = point(0, series[0])
      ctx.moveTo(first.x, top + usable)
      ctx.lineTo(first.x, first.y)
      for (var i = 1; i < count; i++) {
        var p = point(i, series[i])
        ctx.lineTo(p.x, p.y)
      }
      var last = point(count - 1, series[count - 1])
      ctx.lineTo(last.x, top + usable)
      ctx.closePath()
      ctx.globalAlpha = 0.16
      ctx.fillStyle = String(color)
      ctx.fill()
      ctx.globalAlpha = 1.0

      ctx.beginPath()
      for (var j = 0; j < count; j++) {
        var q = point(j, series[j])
        if (j === 0) ctx.moveTo(q.x, q.y)
        else ctx.lineTo(q.x, q.y)
      }
      ctx.strokeStyle = String(color)
      ctx.lineWidth = 2
      ctx.lineJoin = "round"
      ctx.stroke()
    }

    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      var w = canvas.width
      var h = canvas.height
      if (w <= 0 || h <= 0) return
      var top = 6
      var usable = Math.max(1, h - 12)

      // horizontal guide lines
      ctx.strokeStyle = String(root.gridColor)
      ctx.lineWidth = 1
      ctx.globalAlpha = 0.55
      for (var row = 0; row <= 3; row++) {
        var y = top + usable * row / 3
        ctx.beginPath()
        ctx.moveTo(0, y)
        ctx.lineTo(w, y)
        ctx.stroke()
      }
      ctx.globalAlpha = 1.0

      var down = root.downSeries || []
      var up = root.upSeries || []
      var maxValue = seriesMax(down, up)
      drawSeries(ctx, up, root.uploadColor, maxValue, top, usable, w)
      drawSeries(ctx, down, root.accent, maxValue, top, usable, w)
    }
  }
}
