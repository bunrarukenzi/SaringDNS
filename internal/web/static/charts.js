// Pembungkus uPlot untuk dashboard saring. Semua teks lewat textContent, tidak pernah sebagai HTML.
(function () {
  "use strict";
  var css = getComputedStyle(document.documentElement);
  function color(name) { return css.getPropertyValue(name).trim() || "#2563eb"; }
  function alpha(hex, a) {
    var m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex);
    if (!m) return hex;
    return "rgba(" + parseInt(m[1], 16) + "," + parseInt(m[2], 16) + "," + parseInt(m[3], 16) + "," + a + ")";
  }
  var nf = new Intl.NumberFormat("id-ID", { maximumFractionDigits: 1 });
  function fmt(v) { return v == null || isNaN(v) ? "—" : nf.format(v); }

  // Tooltip: menampilkan waktu dan nilai mentah tiap seri saat kursor bergerak.
  function tooltip(raw, labels, unit) {
    var tip;
    return {
      hooks: {
        init: function (u) {
          tip = document.createElement("div");
          tip.className = "u-tip";
          tip.hidden = true;
          u.over.appendChild(tip);
        },
        setCursor: function (u) {
          var i = u.cursor.idx;
          if (i == null || u.cursor.left < 0) { tip.hidden = true; return; }
          var data = raw();
          while (tip.firstChild) tip.removeChild(tip.firstChild);
          var t = new Date(data[0][i] * 1000);
          var head = document.createElement("b");
          head.textContent = t.toLocaleString("id-ID", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
          tip.appendChild(head);
          for (var s = 1; s < data.length; s++) {
            var line = document.createElement("div");
            line.textContent = labels[s - 1] + ": " + fmt(data[s][i]) + (unit ? " " + unit : "");
            tip.appendChild(line);
          }
          tip.hidden = false;
          tip.style.setProperty("left", u.cursor.left + "px");
          tip.style.setProperty("top", Math.max(u.cursor.top, 30) + "px");
        }
      }
    };
  }

  // Label sumbu waktu: jam 24-jam ("21.40"), atau tanggal bila rentang > 2 hari.
  var fHour = new Intl.DateTimeFormat("id-ID", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  var fDay = new Intl.DateTimeFormat("id-ID", { day: "numeric", month: "short" });
  function timeLabels(u, vals) {
    var span = u.scales.x.max - u.scales.x.min, f = span > 2 * 86400 ? fDay : fHour;
    return vals.map(function (v) { return f.format(new Date(v * 1000)); });
  }

  function axes(yfmt) {
    var grid = { stroke: color("--line"), width: 1 };
    var font = "12px system-ui, sans-serif";
    return [
      { stroke: color("--muted"), grid: { show: false }, ticks: { show: false }, font: font, space: 70, values: timeLabels },
      { stroke: color("--muted"), grid: grid, ticks: { show: false }, font: font, size: 46, space: 30,
        values: function (u, vals) { return vals.map(yfmt || fmt); } }
    ];
  }

  function observe(el, u) {
    if (!window.ResizeObserver) return;
    new ResizeObserver(function () {
      var w = el.clientWidth, h = el.clientHeight;
      if (w > 0 && h > 0 && (w !== u.width || h !== u.height)) u.setSize({ width: w, height: h });
    }).observe(el);
  }

  // line(el, {series:[{label, color, fill}], unit}) → {set(data)}; data = [t[], s1[], ...] dengan null = celah.
  function line(el, o) {
    var current = [[]];
    var series = [{}].concat(o.series.map(function (s) {
      var c = color(s.color);
      return { label: s.label, stroke: c, width: 2, fill: s.fill ? alpha(c, 0.10) : undefined, points: { show: false }, spanGaps: false };
    }));
    var u = null;
    return {
      set: function (data) {
        current = data;
        if (!u) {
          while (el.firstChild) el.removeChild(el.firstChild);
          u = new uPlot({
            width: el.clientWidth || 300, height: el.clientHeight || 190, series: series, axes: axes(o.yfmt),
            legend: { show: false }, cursor: { y: false, points: { size: 6 } },
            scales: { x: { time: true }, y: { range: function (u, min, max) { return [0, Math.max(max || 0, o.minMax || 1) * 1.1]; } } },
            plugins: [tooltip(function () { return current; }, o.series.map(function (s) { return s.label; }), o.unit)]
          }, data, el);
          observe(el, u);
        } else {
          u.setData(data);
        }
      }
    };
  }

  // bars(el, {series, unit}): batang bertumpuk. data = [t[], a[], b[]]; digambar sebagai a+b (atas) lalu a.
  function bars(el, o) {
    var raw = [[]];
    var u = null;
    var cols = o.series.map(function (s) { return color(s.color); });
    function stack(d) {
      var top = d[1].map(function (v, i) { return (v || 0) + (d[2][i] || 0); });
      return [d[0], top, d[1]];
    }
    return {
      set: function (data) {
        raw = data;
        var s = stack(data);
        if (!u) {
          while (el.firstChild) el.removeChild(el.firstChild);
          var p = uPlot.paths.bars({ size: [0.7, 40] });
          u = new uPlot({
            width: el.clientWidth || 300, height: el.clientHeight || 190, axes: axes(o.yfmt), legend: { show: false },
            cursor: { y: false, points: { show: false } },
            scales: { x: { time: true }, y: { range: function (u, min, max) { return [0, Math.max(max || 0, 1) * 1.1]; } } },
            series: [{}, { label: o.series[1].label, fill: cols[1], stroke: cols[1], paths: p, points: { show: false } },
              { label: o.series[0].label, fill: cols[0], stroke: cols[0], paths: p, points: { show: false } }],
            plugins: [tooltip(function () { return raw; }, o.series.map(function (x) { return x.label; }), o.unit)]
          }, s, el);
          observe(el, u);
        } else {
          u.setData(s);
        }
      }
    };
  }

  // spark(el, cssColor): garis kecil tanpa sumbu.
  function spark(el, c) {
    var u = null, col = color(c);
    return {
      set: function (data) {
        if (!u) {
          u = new uPlot({
            width: el.clientWidth || 200, height: el.clientHeight || 36, legend: { show: false }, cursor: { show: false },
            axes: [{ show: false }, { show: false }], scales: { x: { time: false } },
            series: [{}, { stroke: col, width: 1.5, fill: alpha(col, 0.10), points: { show: false } }]
          }, data, el);
          observe(el, u);
        } else {
          u.setData(data);
        }
      }
    };
  }

  window.saringCharts = { line: line, bars: bars, spark: spark, fmt: fmt };
})();
