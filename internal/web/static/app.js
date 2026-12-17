// saring dashboard v2. Semua data dirender lewat textContent, tidak pernah sebagai HTML.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var nf0 = new Intl.NumberFormat("id-ID", { maximumFractionDigits: 0 });
  var nf1 = new Intl.NumberFormat("id-ID", { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  function n0(v) { return v == null || isNaN(v) ? "—" : nf0.format(v); }
  function n1(v) { return v == null || isNaN(v) ? "—" : nf1.format(v); }
  function setText(id, v) { var el = $(id); if (el) el.textContent = v; }
  function state(el, cls) {
    if (!el) return;
    el.classList.remove("is-ok", "is-bad", "is-warn");
    if (cls) el.classList.add(cls);
  }
  function toLogin(r) { if (r.status === 401) { location.href = "/login"; throw new Error("401"); } return r; }

  // --- menu laci (layar sempit) ---
  var menu = $("menu"), side = $("side"), scrim = null;
  function closeMenu() {
    side.classList.remove("open");
    menu.setAttribute("aria-expanded", "false");
    if (scrim) { scrim.remove(); scrim = null; }
  }
  if (menu && side) {
    menu.addEventListener("click", function () {
      if (side.classList.contains("open")) { closeMenu(); return; }
      side.classList.add("open");
      menu.setAttribute("aria-expanded", "true");
      scrim = document.createElement("div");
      scrim.className = "scrim";
      scrim.addEventListener("click", closeMenu);
      document.body.appendChild(scrim);
      var first = side.querySelector("a");
      if (first) first.focus();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && side.classList.contains("open")) { closeMenu(); menu.focus(); }
    });
  }

  // --- kesehatan (sidebar + pill), dari /api/summary ---
  function health(s) {
    var h = s.health || {}, card = $("health"), pill = $("pill");
    var down = [];
    if (!h.dnsdist) down.push("dnsdist");
    if (!h.unbound) down.push("unbound");
    if (down.length) {
      state(card, "is-bad"); setText("health-text", down.join(" dan ") + " mati");
    } else {
      state(card, "is-ok"); setText("health-text", "Semua layanan jalan");
    }
    var disk = h.disk_pct;
    setText("health-sub", "dnsdist · unbound · saring" + (disk != null ? " · disk " + n0(disk) + "%" : ""));
    if (disk >= 90 && !down.length) state(card, "is-warn");
    if (down.length) { state(pill, "is-bad"); setText("pill-text", "Resolver bermasalah"); }
    else if (s.qps == null) { state(pill, "is-warn"); setText("pill-text", "Menunggu data dnsdist"); }
    else { state(pill, "is-ok"); setText("pill-text", "Resolver normal"); }
  }

  // --- feed query (Ringkasan dan Log) ---
  function result(q) {
    var tag = document.createElement("span");
    if (q.list === "trustpositif" || q.list === "custom") { tag.className = "tag blk"; tag.textContent = q.list === "custom" ? "Diblokir · tambahan" : "Diblokir · TP"; }
    else if (q.list === "whitelist") { tag.className = "tag wl"; tag.textContent = "Whitelist"; }
    else { tag.className = "tag ok"; tag.textContent = q.rcode || "OK"; }
    return tag;
  }
  // feedTable menambah baris terbaru di atas tbody dan memangkas ke max baris.
  function feedTable(tbody, max) {
    var fresh = !!tbody.querySelector(".empty");
    return {
      reset: function () { fresh = true; },
      add: function (q) {
        if (fresh) { while (tbody.firstChild) tbody.removeChild(tbody.firstChild); fresh = false; }
        var tr = document.createElement("tr");
        tr.className = "new";
        [new Date(q.t * 1000).toLocaleTimeString("id-ID", tf.time), q.client, q.name, q.qtype].forEach(function (v) {
          var td = document.createElement("td"); td.textContent = v; tr.appendChild(td);
        });
        var td = document.createElement("td"); td.appendChild(result(q)); tr.appendChild(td);
        tbody.insertBefore(tr, tbody.firstChild);
        while (tbody.rows.length > max) tbody.deleteRow(-1);
      }
    };
  }
  // stream membuka SSE; onSummary/onQuery dipanggil per event.
  function stream(params, onSummary, onQuery) {
    var live = $("live");
    var es = new EventSource("/api/stream" + (params ? "?" + params : ""));
    es.addEventListener("open", function () { live.className = "live"; live.textContent = "LIVE"; });
    es.addEventListener("summary", function (e) { onSummary(JSON.parse(e.data)); });
    es.addEventListener("query", function (e) { onQuery(JSON.parse(e.data)); });
    es.addEventListener("error", function () {
      live.className = "live off"; live.textContent = "Terputus, menyambung ulang…";
      // Stream berakhir saat sesi habis: cek dan arahkan ke login.
      fetch("/api/summary", { credentials: "same-origin" }).then(toLogin).catch(function () {});
    });
    return es;
  }
  function pauseButton(onChange) {
    var b = $("pause"), paused = false;
    b.addEventListener("click", function () {
      paused = !paused;
      b.setAttribute("aria-pressed", String(paused));
      b.textContent = paused ? "Lanjut" : "Jeda";
      onChange(paused);
    });
  }

  // Waktu dari server (UTC) ditampilkan di zona waktu browser.
  var tf = {
    dt: { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" },
    full: { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" },
    time: { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }
  };
  document.querySelectorAll("time[datetime]").forEach(function (el) {
    var d = new Date(el.getAttribute("datetime"));
    if (!isNaN(d)) el.textContent = d.toLocaleString("id-ID", tf[el.dataset.f] || tf.dt);
  });

  var isStatus = !!$("ch-traffic");
  if (!isStatus) {
    var lf = $("logfeed");
    if (lf) {
      // Halaman Log: feed live dengan filter yang sama dengan tabel server.
      var p = new URLSearchParams();
      ["only", "client", "q"].forEach(function (k) { if (lf.dataset[k]) p.set(k, lf.dataset[k]); });
      var table = feedTable(lf, 200), lpaused = false;
      pauseButton(function (v) { lpaused = v; });
      stream(p.toString(), health, function (q) { if (!lpaused) table.add(q); });
      return;
    }
    // Halaman lain: cukup isi kartu kesehatan.
    var poll = function () {
      fetch("/api/summary", { credentials: "same-origin" }).then(toLogin).then(function (r) { return r.json(); }).then(health).catch(function () {});
    };
    if ($("health")) { poll(); setInterval(poll, 15000); }
    return;
  }

  // --- halaman Ringkasan ---
  var C = window.saringCharts;
  var RANGES = { "15m": "15 menit", "1h": "1 jam", "24h": "24 jam", "7d": "7 hari" };
  var range = new URLSearchParams(location.search).get("range");
  if (!RANGES[range]) range = "1h";
  var charts = {
    traffic: C.line($("ch-traffic"), { series: [{ label: "Total", color: "--accent", fill: true }, { label: "Cache", color: "--c2" }, { label: "Diblokir", color: "--bad" }], unit: "q/s" }),
    blocked: C.bars($("ch-blocked"), { series: [{ label: "Trust Positif", color: "--bad" }, { label: "Tambahan", color: "--c3" }], unit: "query" }),
    latency: C.line($("ch-latency"), { series: [{ label: "Rata-rata", color: "--accent" }, { label: "p95", color: "--c4" }], unit: "ms" }),
    resource: C.line($("ch-resource"), { series: [{ label: "CPU", color: "--accent" }, { label: "RAM", color: "--c2" }], unit: "%", minMax: 100 })
  };
  var sparks = {
    qps: C.spark($("s-qps"), "--accent"), blocked: C.spark($("s-blocked"), "--bad"),
    cache: C.spark($("s-cache"), "--c2"), lat: C.spark($("s-lat"), "--c4")
  };

  function stats(arr) {
    var sum = 0, n = 0, max = null;
    arr.forEach(function (v) { if (v != null) { sum += v; n++; if (max == null || v > max) max = v; } });
    return { avg: n ? sum / n : null, max: max, sum: sum, n: n };
  }
  function label(id, text) { var el = $(id); if (el) el.setAttribute("aria-label", text); }
  function trend(id, v, unit, goodUp, word) {
    var el = $(id);
    if (!el) return;
    el.classList.remove("up", "dn");
    if (v == null) { el.textContent = range === "7d" ? "tanpa pembanding untuk 7 hari" : "belum ada pembanding"; return; }
    var up = v >= 0;
    el.classList.add(up === goodUp ? "up" : "dn");
    el.textContent = (up ? "▲ " : "▼ ") + n1(Math.abs(v)) + unit + " dari " + word;
  }

  function loadMetrics() {
    return fetch("/api/metrics?range=" + range + "&bars=24", { credentials: "same-origin" }).then(toLogin).then(function (r) { return r.json(); }).then(function (m) {
      var t = m.t, step = m.step;
      var cache = m.qps.map(function (q, i) { return q == null || m.cache_pct[i] == null ? null : q * m.cache_pct[i] / 100; });
      var blk = m.qps.map(function (q, i) {
        var a = m.blocked_tp[i], b = m.blocked_custom[i];
        return a == null && b == null ? null : ((a || 0) + (b || 0)) / step;
      });
      charts.traffic.set([t, m.qps, cache, blk]);
      charts.blocked.set([m.bars.t, m.bars.tp, m.bars.custom]);
      charts.latency.set([t, m.lat_avg_ms, m.lat_p95_ms]);
      charts.resource.set([t, m.cpu, m.ram]);
      // Sparkline mulai dari sampel pertama yang ada, agar tidak berupa titik di ujung.
      var f0 = m.qps.findIndex(function (v) { return v != null; });
      var cut = function (a) { return f0 > 0 ? a.slice(f0) : a; };
      sparks.qps.set([cut(t), cut(m.qps)]);
      sparks.blocked.set([cut(t), cut(blk)]);
      sparks.cache.set([cut(t), cut(m.cache_pct)]);
      sparks.lat.set([cut(t), cut(m.lat_avg_ms)]);

      var word = RANGES[range] + " sebelumnya", q = stats(m.qps), l = stats(m.lat_avg_ms), p = stats(m.lat_p95_ms);
      var tb = stats(m.bars.tp).sum + stats(m.bars.custom).sum, r = stats(m.cpu), ram = stats(m.ram);
      trend("t-qps", m.trend.qps, "%", true, word);
      trend("t-cache", m.trend.cache_pct, " poin", true, word);
      trend("t-lat", m.trend.lat_avg_ms, "%", false, word);
      setText("t-blocked", n0(tb) + " query dalam " + RANGES[range]);
      if (m.dnssec_bogus) {
        var bg = stats(m.dnssec_bogus), sc = stats(m.dnssec_secure);
        setText("t-dnssec", bg.n ? n0(bg.sum) + " gagal validasi dalam " + RANGES[range] : "Menunggu data");
        setText("t-secure", sc.n ? n0(sc.sum) + " jawaban tervalidasi" : " ");
      }
      var span = " dalam " + RANGES[range] + " terakhir";
      label("ch-traffic", q.n ? "Trafik query" + span + ": rata-rata " + n1(q.avg) + " query per detik, puncak " + n1(q.max) : "Trafik query: belum ada data");
      label("ch-blocked", "Query diblokir" + span + ": " + n0(tb) + " query");
      label("ch-latency", l.n ? "Latensi" + span + ": rata-rata " + n1(l.avg) + " ms, p95 tertinggi " + n1(p.max) + " ms" : "Latensi: belum ada data");
      label("ch-resource", r.n ? "Resource" + span + ": CPU rata-rata " + n0(r.avg) + "%, RAM rata-rata " + n0(ram.avg) + "%" : "Resource: belum ada data");
    }).catch(function () {});
  }

  var timer = null;
  function schedule() {
    clearInterval(timer);
    timer = setInterval(loadMetrics, range === "15m" || range === "1h" ? 10000 : 60000);
  }
  document.querySelectorAll("[data-range]").forEach(function (b) {
    b.setAttribute("aria-pressed", String(b.dataset.range === range));
    b.addEventListener("click", function () {
      range = b.dataset.range;
      document.querySelectorAll("[data-range]").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
      var u = new URL(location.href);
      u.searchParams.set("range", range);
      history.replaceState(null, "", u);
      loadMetrics();
      schedule();
    });
  });
  loadMetrics();
  schedule();

  // --- Trust Positif ---
  var tp = null;
  function dur(sec) {
    if (sec <= 0) return "sebentar lagi";
    var h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60);
    return h ? h + " j " + m + " m" : m ? m + " m" : Math.floor(sec) + " d";
  }
  function tpTick() {
    if (!tp) return;
    var now = Date.now() / 1000;
    if (tp.next_update) {
      setText("tp-next", dur(tp.next_update - now));
      if (tp.last_success && tp.next_update > tp.last_success) {
        var pct = Math.min(100, Math.max(0, (now - tp.last_success) / (tp.next_update - tp.last_success) * 100));
        $("tp-prog").style.setProperty("--w", pct + "%");
      }
    }
  }
  setInterval(tpTick, 1000);

  function bars(id, list, total) {
    var ol = $(id);
    while (ol.firstChild) ol.removeChild(ol.firstChild);
    if (!list || !list.length) {
      var e = document.createElement("li"); e.className = "empty"; e.textContent = "Belum ada data"; ol.appendChild(e); return;
    }
    var max = list[0].n || 1;
    list.slice(0, 5).forEach(function (c) {
      var li = document.createElement("li");
      var k = document.createElement("span"); k.textContent = c.key; k.title = c.key;
      var v = document.createElement("span"); v.className = "muted"; v.textContent = n0(c.n);
      var tr = document.createElement("span"); tr.className = "t";
      var i = document.createElement("i"); i.style.setProperty("--w", (c.n / max * 100) + "%");
      tr.appendChild(i); li.appendChild(k); li.appendChild(v); li.appendChild(tr); ol.appendChild(li);
    });
  }

  function summary(s) {
    health(s);
    setText("k-qps", n0(s.qps));
    setText("k-blocked", s.blocked_pct == null ? "—" : n1(s.blocked_pct).replace(/,0$/, "") + "%");
    setText("k-cache", s.cache_pct == null ? "—" : n1(s.cache_pct) + "%");
    setText("k-lat", s.lat_ms == null ? "—" : n1(s.lat_ms) + " ms");
    if (s.dnssec) {
      setText("k-dnssec", s.dnssec.enabled ? "Aktif" : "Mati");
      $("k-dnssec").className = "v " + (s.dnssec.enabled ? "ok" : "warn");
    }
    tp = s.tp;
    setText("tp-active", n0(tp.active));
    if (tp.last_success) setText("tp-last", new Date(tp.last_success * 1000).toLocaleString("id-ID", tf.dt));
    var d = $("tp-diff");
    if (tp.prev) {
      var diff = tp.active - tp.prev;
      d.textContent = (diff > 0 ? "+" : "") + n0(diff) + " domain";
      d.className = diff > 0 ? "ok" : diff < 0 ? "warn" : "";
    } else d.textContent = "—";
    setText("tp-ps", n0(tp.ps_rejected));
    tpTick();
    bars("top-blocked", s.top_blocked);
    bars("top-clients", s.top_clients);
  }

  // --- feed live (SSE) ---
  var feed = feedTable($("feed"), 8), paused = false, onlyBlocked = false, es = null;
  function connect() {
    if (es) es.close();
    es = stream(onlyBlocked ? "only=blocked" : "", summary, function (q) { if (!paused) feed.add(q); });
  }
  pauseButton(function (v) { paused = v; });
  $("only-blocked").addEventListener("click", function () {
    onlyBlocked = !onlyBlocked;
    this.setAttribute("aria-pressed", String(onlyBlocked));
    feed.reset();
    connect();
  });
  connect();
})();
