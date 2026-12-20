"use strict";

(function () {
  const tokenMeta = document.querySelector('meta[name="vibe-token"]');
  const TOKEN = tokenMeta ? tokenMeta.content : "";
  const $ = (sel, root = document) => root.querySelector(sel);
  const RANGE_LABELS = { 15: "15 минут", 60: "последний час", 360: "последние 6 часов", 1440: "последние 24 часа" };
  const shortRange = (minutes) => (minutes === 15 ? "15 мин" : minutes === 60 ? "1 ч" : minutes === 360 ? "6 ч" : minutes === 1440 ? "24 ч" : `${minutes} мин`);

  const state = {
    role: null,
    configPath: "",
    config: null,
    overview: null,
    tab: "overview",
    rates: { rx: 0, tx: 0 },
    prev: { rx: null, tx: null, t: null },
    rangeMinutes: 60,
    chartPoints: [],
    history: { samples: [], available: false, path: "", interval: 5, loaded: false },
    lastHistoryFetch: 0,
    live: null,
    clients: { available: false, sessions: [], error: "", loaded: false },
    lastClientsFetch: 0,
    logs: { path: "", available: false, lines: [] },
    busy: null,
    dirty: false,
    polling: false,
    loading: false,
    lastLogFetch: 0,
    configSavedAt: 0,
  };

  // ------------------------------------------------------------------ utils

  const fmtBytes = (value) => {
    let n = Number(value) || 0;
    const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let i = 0;
    while (Math.abs(n) >= 1024 && i < units.length - 1) {
      n /= 1024;
      i += 1;
    }
    const digits = i === 0 ? 0 : n >= 100 ? 0 : n >= 10 ? 1 : 2;
    return `${n.toFixed(digits).replace(".", ",")} ${units[i]}`;
  };

  const fmtRate = (value) => {
    const n = Number(value) || 0;
    if (!Number.isFinite(n) || n <= 0) return "0 Б/с";
    return `${fmtBytes(n)}/с`;
  };

  const fmtNumber = (value) => {
    const n = Number(value) || 0;
    return Math.round(n).toLocaleString("ru-RU");
  };

  const fmtTime = (value) => {
    const d = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleTimeString("ru-RU", { hour12: false });
  };

  const fmtAge = (seconds) => {
    let sec = Math.max(0, Math.round(Number(seconds) || 0));
    if (sec < 60) return `${sec} с`;
    const min = Math.floor(sec / 60);
    const hours = Math.floor(min / 60);
    const days = Math.floor(hours / 24);
    if (hours < 1) return `${min} мин`;
    if (days < 1) return `${hours} ч ${min % 60} мин`;
    return `${days} д ${hours % 24} ч`;
  };

  const basename = (path) => {
    if (!path) return "";
    const parts = String(path).split(/[\\/]/);
    return parts[parts.length - 1] || path;
  };

  const SERVICE_LABELS = {
    running: "работает",
    stopped: "остановлена",
    "not installed": "не установлена",
    unavailable: "недоступна",
    starting: "запускается",
    stopping: "останавливается",
    active: "активна",
    inactive: "неактивна",
    failed: "ошибка",
    installed: "установлена",
  };

  const serviceLabel = (raw) => {
    if (!raw) return "";
    const value = String(raw).replace(/^service:\s*/, "");
    return SERVICE_LABELS[value.toLowerCase()] || value;
  };

  async function api(path, opts = {}) {
    const headers = Object.assign({ "X-Vibe-Token": TOKEN }, opts.headers || {});
    const init = { method: opts.method || "GET", headers, cache: "no-store" };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = opts.body;
    }
    const res = await fetch(path, init);
    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_err) {
        data = { error: text };
      }
    }
    if (!res.ok) {
      const msg = (data && data.error) || `ошибка запроса (${res.status})`;
      throw new Error(msg);
    }
    return data;
  }

  function h(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key === "value") node.value = value;
      else if (key === "checked" || key === "disabled" || key === "hidden") node[key] = Boolean(value);
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  let toastTimer = 0;
  function toast(message, isError = false) {
    const node = $("#toast");
    if (!node) return;
    node.textContent = message;
    node.classList.toggle("error", isError);
    node.classList.add("show");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => node.classList.remove("show"), 4500);
  }

  let cfgToastTimer = 0;
  function configToast(message, isError = false) {
    const node = $("#configToast");
    if (!node) return;
    node.textContent = message;
    node.classList.toggle("error", isError);
    node.hidden = false;
    window.clearTimeout(cfgToastTimer);
    if (!isError) {
      cfgToastTimer = window.setTimeout(() => {
        node.hidden = true;
      }, 6000);
    }
  }

  function setDirty(dirty) {
    state.dirty = dirty;
    const flag = $("#dirtyFlag");
    if (flag) flag.hidden = !dirty;
  }

  // ------------------------------------------------------------------ tabs

  function setTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tab}`);
    });
    if (tab === "overview") window.requestAnimationFrame(drawChart);
    if (tab === "logs") loadLogs();
  }

  // ------------------------------------------------------------------ header / overview

  function transportLabel(role, config) {
    if (!config) return "—";
    if (role === "server") {
      if (config.transport) return config.transport.toUpperCase();
      const parts = [];
      if (config.tls) parts.push("TLS");
      if (config.raw) parts.push("RAW");
      parts.push("UDP");
      return parts.join(" · ");
    }
    if (config.transport) return config.transport.toUpperCase();
    return "авто · TLS → RAW → UDP";
  }

  function renderHeader() {
    const roleBadge = $("#roleBadge");
    const chip = $("#configChip");
    const role = state.role || "client";
    roleBadge.textContent = role === "server" ? "сервер" : "клиент";
    roleBadge.classList.toggle("server", role === "server");
    const path = state.configPath || "";
    chip.textContent = basename(path) || "config.yaml";
    chip.title = path;
    const label = $("#configPathLabel");
    if (label) label.textContent = path || "Путь к конфигурации не задан";
  }

  function renderOverview() {
    const role = state.role || "client";
    const cfg = state.config;
    const status = state.overview && state.overview.status ? state.overview.status : null;
    const connected = Boolean(status && status.connected);
    const m = (status && status.metrics) || {};
    const busy = state.busy;

    const dot = $("#statusDot");
    dot.className = "status-dot";
    if (busy) {
      dot.classList.add("busy");
    } else if (connected) {
      dot.classList.add("online");
    } else if (status) {
      dot.classList.add(role === "server" ? "error" : "offline");
    }

    const heroState = $("#heroState");
    const heroDetail = $("#heroDetail");
    if (busy === "connect") heroState.textContent = "Подключаем туннель…";
    else if (busy === "disconnect") heroState.textContent = "Останавливаем туннель…";
    else if (connected) heroState.textContent = role === "server" ? "Сервер на связи" : "Туннель на связи";
    else if (!status) heroState.textContent = "Загружаем статус…";
    else heroState.textContent = role === "server" ? "Демон недоступен" : "Туннель выключен";

    if (connected) {
      if (role === "client") {
        const endpoint = (cfg && cfg.server) || "настроенный сервер";
        heroDetail.textContent = `Трафик идёт через ${endpoint} · ${transportLabel(role, cfg)}.`;
      } else {
        const socks = cfg ? [cfg.listen, cfg.tls && cfg.tls.listen, cfg.raw && cfg.raw.listen].filter(Boolean) : [];
        heroDetail.textContent = `Сокет управления отвечает${socks.length ? ` · слушают: ${socks.join(", ")}` : ""}.`;
      }
    } else if (status && status.error) {
      heroDetail.textContent = status.error;
    } else if (!state.config) {
      heroDetail.textContent = "Читаем конфигурацию…";
    } else {
      heroDetail.textContent = "Ни один демон не отвечает на сокете управления.";
    }

    renderHeroChips(role, cfg, status, connected);
    renderActions(role, connected, busy);
    renderMetrics(role, m, connected);

    const details = $("#detailsList");
    details.replaceChildren();
    const pairs = buildDetailPairs(role, cfg);
    for (const [label, value] of pairs) {
      details.append(h("div", {}, [h("dt", { text: label }), h("dd", { text: value, title: value })]));
    }
    const detailsSub = $("#detailsSub");
    if (detailsSub) detailsSub.textContent = state.configPath || (role === "server" ? "Профиль сервера" : "Профиль клиента");

    renderSessionStats(role, m);

    const rawNode = $("#rawStatus");
    if (rawNode) {
      if (status && status.raw) rawNode.textContent = status.raw;
      else if (status && status.error) rawNode.textContent = status.error;
      else rawNode.textContent = "Ответа пока нет.";
    }
    renderClients();
  }

  // ------------------------------------------------------------------ server clients

  async function loadClients(force = false) {
    if ((state.role || "client") !== "server") {
      renderClients();
      return;
    }
    const now = Date.now();
    if (!force && now - state.lastClientsFetch < 3000) return;
    state.lastClientsFetch = now;
    try {
      const data = await api("/api/sessions");
      state.clients = {
        available: Boolean(data.available),
        sessions: Array.isArray(data.sessions) ? data.sessions : [],
        error: data.error || "",
        loaded: true,
      };
    } catch (err) {
      state.clients = { available: false, sessions: [], error: err.message, loaded: true };
    }
    renderClients();
  }

  function renderClients() {
    const panel = $("#serverClientsPanel");
    if (!panel) return;
    const isServer = (state.role || "client") === "server";
    panel.hidden = !isServer;
    if (!isServer) return;
    const body = $("#clientsBody");
    const wrap = $("#clientsTableWrap");
    const empty = $("#clientsEmpty");
    const errNode = $("#clientsError");
    const summary = $("#clientsSummary");
    if (!body) return;
    body.replaceChildren();
    const c = state.clients || { sessions: [], error: "" };
    const list = c.sessions || [];
    const hasError = Boolean(c.error);
    if (summary) {
      summary.textContent = list.length
        ? `Подключено клиентов: ${list.length}`
        : hasError
          ? "Список клиентов недоступен"
          : "Клиенты сервера";
    }
    wrap.hidden = list.length === 0;
    empty.hidden = list.length > 0 || hasError;
    errNode.hidden = !hasError;
    errNode.textContent = c.error || "";
    const nowSec = Date.now() / 1000;
    for (const s of list) {
      const fp = s.key_fingerprint || (s.client_key ? String(s.client_key).slice(0, 16) : "—");
      const keyCell = h("td", {}, [
        h("span", { class: "client-fp", text: fp, title: s.client_key || "" }),
        h("span", { class: "client-sub", text: `сессия #${s.sid}` }),
      ]);
      const addrs = [s.ip, s.ip6].filter(Boolean);
      const addrCell = h("td", { class: "client-addr", text: addrs.length ? addrs.join(" · ") : "—" });
      const remoteCell = h("td", { class: "mono", text: s.remote_addr || "—" });
      const uptime = s.connected_at ? nowSec - Number(s.connected_at) : 0;
      const connCell = h("td", {}, [
        h("span", { text: fmtAge(uptime) }),
        h("span", { class: "client-sub", text: s.last_seen ? `виден ${fmtTime(s.last_seen * 1000)}` : "" }),
      ]);
      const trafficCell = h("td", { class: "mono" }, [
        h("span", { text: `↓ ${fmtBytes(s.tx_bytes)}` }),
        h("span", { class: "client-sub", text: `↑ ${fmtBytes(s.rx_bytes)}` }),
      ]);
      const pktCell = h("td", { class: "mono", text: `${fmtNumber(s.tx_packets)} / ${fmtNumber(s.rx_packets)}` });
      const dropCell = h("td", { class: "mono", text: fmtNumber(s.dropped) });
      body.append(h("tr", {}, [keyCell, addrCell, remoteCell, connCell, trafficCell, pktCell, dropCell]));
    }
  }

  function renderHeroChips(role, cfg, status, connected) {
    const box = $("#heroChips");
    if (!box) return;
    box.replaceChildren();
    const add = (key, value) => {
      box.append(h("span", { class: "tag" }, [h("strong", { text: key }), " ", value]));
    };
    if (cfg) {
      if (role === "client") {
        add("сервер", cfg.server || "—");
        add("транспорт", transportLabel(role, cfg));
        add("mtu", String(cfg.mtu || "—"));
        if (cfg.tls) add("tls", cfg.tls.server_name || cfg.tls.fingerprint || "browser");
      } else {
        add("слушают", cfg.listen || "—");
        add("подсеть", cfg.subnet || "—");
        add("mtu", String(cfg.mtu || "—"));
        add("nat", cfg.nat ? "вкл" : "выкл");
      }
    }
    if (status && status.service) add("сервис", serviceLabel(status.service));
    if (connected) add("ctl", "на связи");
    if (status && status.updatedAt) add("обновлено", fmtTime(status.updatedAt));
  }

  function renderActions(role, connected, busy) {
    const actions = $("#heroActions");
    const note = $("#serverNote");
    if (role === "server") {
      actions.hidden = true;
      note.hidden = false;
      return;
    }
    actions.hidden = false;
    note.hidden = true;
    const connectBtn = $("#connectBtn");
    const disconnectBtn = $("#disconnectBtn");
    connectBtn.disabled = connected || Boolean(busy);
    disconnectBtn.disabled = !connected || Boolean(busy);
    connectBtn.classList.toggle("busy", busy === "connect");
    disconnectBtn.classList.toggle("busy", busy === "disconnect");
  }

  function renderMetrics(role, m, connected) {
    const downRate = $("#downRate");
    const upRate = $("#upRate");
    const downSub = $("#downSub");
    const upSub = $("#upSub");
    const thirdLabel = $("#thirdMetricLabel");
    const thirdValue = $("#thirdMetricValue");
    const thirdSub = $("#thirdMetricSub");
    const fourthLabel = $("#fourthMetricLabel");
    const fourthValue = $("#fourthMetricValue");
    const fourthSub = $("#fourthMetricSub");

    if (role === "server") {
      const down = Number(m.tx_bytes) || 0;
      const up = Number(m.rx_bytes) || 0;
      downRate.textContent = connected ? fmtRate(state.rates.rawTx) : "—";
      upRate.textContent = connected ? fmtRate(state.rates.rawRx) : "—";
      downSub.textContent = `отправлено ${fmtBytes(down)} · пакетов ${fmtNumber(m.tx_packets)}`;
      upSub.textContent = `получено ${fmtBytes(up)} · пакетов ${fmtNumber(m.rx_packets)}`;
      thirdLabel.textContent = "Сессии";
      thirdValue.textContent = connected ? fmtNumber(m.sessions) : "—";
      thirdSub.textContent = `в ожидании ${fmtNumber(m.pending)}`;
      fourthLabel.textContent = "Потери";
      fourthValue.textContent = fmtNumber(m.dropped);
      fourthSub.textContent = `рукопожатий ${fmtNumber(m.handshakes)}`;
    } else {
      downRate.textContent = connected ? fmtRate(state.rates.rawRx) : "—";
      upRate.textContent = connected ? fmtRate(state.rates.rawTx) : "—";
      downSub.textContent = `всего ${fmtBytes(m.rx_bytes)} · пакетов ${fmtNumber(m.rx_packets)}`;
      upSub.textContent = `всего ${fmtBytes(m.tx_bytes)} · пакетов ${fmtNumber(m.tx_packets)}`;
      thirdLabel.textContent = "Задержка";
      thirdValue.textContent = connected && Number(m.rtt_ms) > 0 ? `${Number(m.rtt_ms).toFixed(1).replace(".", ",")} мс` : "—";
      thirdSub.textContent = `потери ${Number(m.loss_percent || 0).toFixed(2).replace(".", ",")}%`;
      fourthLabel.textContent = "Потери";
      fourthValue.textContent = fmtNumber(m.dropped);
      fourthSub.textContent = `рукопожатий ${fmtNumber(m.handshakes)} · ротаций ${fmtNumber(m.rekeys)}`;
    }
  }

  function buildDetailPairs(role, cfg) {
    if (!cfg) return [["Профиль", "не загружен"]];
    if (role === "server") {
      return [
        ["Роль", "сервер"],
        ["UDP", cfg.listen || "—"],
        ["TLS", cfg.tls && cfg.tls.listen ? cfg.tls.listen : "выключен"],
        ["Raw TCP", cfg.raw && cfg.raw.listen ? cfg.raw.listen : "выключен"],
        ["Подсеть v4", cfg.subnet || "—"],
        ["Подсеть v6", cfg.subnet6 || "выключена"],
        ["NAT", cfg.nat ? "включён" : "выключен"],
        ["MTU", String(cfg.mtu || "—")],
        ["DNS", cfg.dns || "выключен"],
        ["Допуск", (cfg.peers || []).length ? `клиентов: ${cfg.peers.length}` : "любой клиент"],
        ["Метрики", cfg.metrics || "выключены"],
        ["Сокет управления", cfg.ctl || "не задан"],
      ];
    }
    return [
      ["Роль", "клиент"],
      ["Сервер", cfg.server || "—"],
      ["Транспорт", transportLabel(role, cfg)],
      ["UDP-адрес", cfg.udp_server || cfg.server || "—"],
      ["Резервный raw", cfg.raw_server || "не задан"],
      ["TLS", cfg.tls ? `${cfg.tls.server_name || "browser"} · ${cfg.tls.fingerprint || "chrome"}` : "выключен"],
      ["MTU", String(cfg.mtu || "—")],
      ["Маршрутизация", cfg.setup_routing ? "автоматическая" : "вручную"],
      ["DNS", cfg.setup_dns ? "через туннель" : "системный"],
      ["Kill switch", cfg.kill_switch ? "включён" : "выключен"],
      ["Метрики", cfg.metrics || "выключены"],
      ["Сокет управления", cfg.ctl || "не задан"],
    ];
  }

  function renderSessionStats(role, m) {
    const box = $("#sessionStats");
    if (!box) return;
    box.replaceChildren();
    const items = role === "server"
      ? [
          ["Сессии", fmtNumber(m.sessions)],
          ["В ожидании", fmtNumber(m.pending)],
          ["Рукопожатия", fmtNumber(m.handshakes)],
          ["Потери", fmtNumber(m.dropped)],
          ["Пакеты TX", fmtNumber(m.tx_packets)],
          ["Пакеты RX", fmtNumber(m.rx_packets)],
        ]
      : [
          ["Рукопожатия", fmtNumber(m.handshakes)],
          ["Ротации", fmtNumber(m.rekeys)],
          ["Миграции", fmtNumber(m.migrations)],
          ["Переподключения", fmtNumber(m.reconnects)],
          ["Батчи TX/RX", `${fmtNumber(m.batches_tx)} / ${fmtNumber(m.batches_rx)}`],
          ["ICMP PTB", fmtNumber(m.ptb)],
        ];
    for (const [label, value] of items) {
      box.append(h("div", { class: "stat-tile" }, [h("span", { text: label }), h("strong", { text: value })]));
    }
  }

  // ------------------------------------------------------------------ rates + chart

  function updateRates(status) {
    const role = state.role || "client";
    const m = (status && status.metrics) || {};
    const connected = Boolean(status && status.connected);
    const rxTotal = Number(m.rx_bytes) || 0;
    const txTotal = Number(m.tx_bytes) || 0;
    const now = performance.now();
    let rawRx = 0;
    let rawTx = 0;

    if (connected) {
      if (state.prev.rx !== null && state.prev.t !== null && rxTotal >= state.prev.rx && txTotal >= state.prev.tx) {
        const dt = Math.max((now - state.prev.t) / 1000, 0.05);
        rawRx = (rxTotal - state.prev.rx) / dt;
        rawTx = (txTotal - state.prev.tx) / dt;
      }
      state.prev.rx = rxTotal;
      state.prev.tx = txTotal;
      state.prev.t = now;
    } else {
      state.prev.rx = null;
      state.prev.tx = null;
      state.prev.t = null;
    }

    // Role-aware cards: "download" means bytes arriving to users (client rx,
    // server tx) and "upload" bytes leaving users (client tx, server rx).
    const down = role === "server" ? rawTx : rawRx;
    const up = role === "server" ? rawRx : rawTx;
    state.rates = { rx: down, tx: up, rawRx, rawTx };
    state.live = { t: Date.now() / 1000, rx: rawRx, tx: rawTx, connected };
    drawChart();
  }

  async function loadHistory(force = false) {
    const now = Date.now();
    if (!force && now - state.lastHistoryFetch < 4500) return;
    state.lastHistoryFetch = now;
    try {
      const res = await api(`/api/history?minutes=${state.rangeMinutes}`);
      const samples = Array.isArray(res.samples) ? res.samples : [];
      const points = [];
      let prev = null;
      for (const s of samples) {
        const t = Number(s.t) || 0;
        if (t <= 0) continue;
        if (prev && t > prev.t) {
          const dt = t - prev.t;
          let rx = (Number(s.rx_bytes) - Number(prev.rx_bytes)) / dt;
          let tx = (Number(s.tx_bytes) - Number(prev.tx_bytes)) / dt;
          if (!Number.isFinite(rx) || rx < 0) rx = 0;
          if (!Number.isFinite(tx) || tx < 0) tx = 0;
          points.push({ t, rx, tx });
        }
        prev = s;
      }
      if (samples.length === 1) {
        const t0 = Number(samples[0].t) || Math.floor(Date.now() / 1000);
        points.push({ t: t0, rx: 0, tx: 0 });
      }
      state.chartPoints = points;
      state.history = {
        samples,
        available: Boolean(res.available),
        path: res.path || "",
        interval: Number(res.interval_seconds) || 5,
        loaded: true,
      };
      updateHistoryNote();
      drawChart();
    } catch (err) {
      state.history = { samples: [], available: false, path: "", interval: 5, loaded: true, error: err.message };
      updateHistoryNote();
      drawChart();
    }
  }

  function updateHistoryNote() {
    const node = $("#historyNote");
    if (!node) return;
    const h = state.history || {};
    if (h.error) {
      node.textContent = `История недоступна: ${h.error}`;
      return;
    }
    const samples = h.samples || [];
    if (!samples.length) {
      node.textContent = h.available
        ? `История пока пуста · файл: ${h.path || "—"}`
        : `История начнёт записываться после первого отсчёта · файл: ${h.path || "—"}`;
      return;
    }
    const first = samples[0];
    const last = samples[samples.length - 1];
    node.textContent = `История: ${samples.length} точек · ${fmtTime(first.t * 1000)} → ${fmtTime(last.t * 1000)} · файл: ${h.path || "—"}`;
  }

  function niceCeil(value) {
    if (!Number.isFinite(value) || value <= 0) return 1;
    const exp = Math.floor(Math.log10(value));
    const base = value / Math.pow(10, exp);
    const nice = base <= 1 ? 1 : base <= 2 ? 2 : base <= 5 ? 5 : 10;
    return nice * Math.pow(10, exp);
  }

  function drawChart() {
    const canvas = $("#rateChart");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const W = rect.width;
    const H = rect.height;
    if (W < 10 || H < 10) return;
    const dpr = window.devicePixelRatio || 1;
    const targetW = Math.round(W * dpr);
    const targetH = Math.round(H * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);

    const pad = { l: 8, r: 66, t: 14, b: 24 };
    const plotW = Math.max(W - pad.l - pad.r, 1);
    const plotH = Math.max(H - pad.t - pad.b, 1);
    const rangeSec = Math.max(Number(state.rangeMinutes) || 60, 1) * 60;
    const nowSec = Date.now() / 1000;
    const points = state.chartPoints.slice();
    if (state.live && state.live.connected) {
      const live = state.live;
      if (!points.length || live.t > points[points.length - 1].t + 0.5) {
        points.push({ t: live.t, rx: live.rx, tx: live.tx });
      } else if (points.length) {
        points[points.length - 1] = { t: points[points.length - 1].t, rx: live.rx, tx: live.tx };
      }
    }
    const tEnd = Math.max(nowSec, points.length ? points[points.length - 1].t : nowSec);
    const tStart = tEnd - rangeSec;
    const visible = points.filter((p) => p.t >= tStart && p.t <= tEnd + 1);
    const peak = visible.length ? Math.max(1, ...visible.map((p) => Math.max(p.rx, p.tx))) : 1;
    const maxY = niceCeil(peak);

    const rangeNode = $("#chartRangeLabel");
    if (rangeNode) rangeNode.textContent = `за ${RANGE_LABELS[state.rangeMinutes] || shortRange(state.rangeMinutes)}`;

    // horizontal grid + labels
    ctx.font = '10px "Golos Text", ui-sans-serif, system-ui, sans-serif';
    ctx.textBaseline = "middle";
    for (let i = 0; i <= 4; i += 1) {
      const y = pad.t + (plotH * i) / 4;
      ctx.strokeStyle = i === 4 ? "rgba(35,45,54,0.95)" : "rgba(35,45,54,0.55)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.l, y + 0.5);
      ctx.lineTo(W - pad.r, y + 0.5);
      ctx.stroke();
      if (i < 4) {
        ctx.fillStyle = "#857f71";
        ctx.textAlign = "right";
        ctx.fillText(fmtRate(maxY * (1 - i / 4)), W - 4, y);
      }
    }

    // vertical guide lines at quarter intervals
    ctx.strokeStyle = "rgba(35,45,54,0.28)";
    for (let i = 1; i < 4; i += 1) {
      const x = pad.l + (plotW * i) / 4;
      ctx.beginPath();
      ctx.moveTo(x + 0.5, pad.t);
      ctx.lineTo(x + 0.5, pad.t + plotH);
      ctx.stroke();
    }

    const peakNode = $("#chartPeak");
    if (peakNode) {
      peakNode.textContent = visible.length ? `пик ${fmtRate(Math.max(...visible.map((p) => Math.max(p.rx, p.tx))))}` : "пик —";
    }

    if (!visible.length) {
      ctx.fillStyle = "#857f71";
      ctx.textAlign = "center";
      ctx.font = '12px "Golos Text", ui-sans-serif, system-ui, sans-serif';
      ctx.fillText("Пока нет данных за выбранный период…", W / 2, pad.t + plotH / 2);
      return;
    }

    const xFor = (t) => pad.l + ((t - tStart) / rangeSec) * plotW;
    const yFor = (value) => pad.t + plotH - (Math.min(value, maxY) / maxY) * plotH;

    function strokeSeries(key, lineColor, fillTop) {
      if (!visible.length) return;
      const pts = visible.map((p) => ({ x: xFor(p.t), y: yFor(p[key]) }));
      const bottom = pad.t + plotH;
      const fillPath = new Path2D();
      fillPath.moveTo(pts[0].x, bottom);
      fillPath.lineTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length; i += 1) {
        const prev = pts[i - 1];
        const cur = pts[i];
        const midX = (prev.x + cur.x) / 2;
        fillPath.bezierCurveTo(midX, prev.y, midX, cur.y, cur.x, cur.y);
      }
      fillPath.lineTo(pts[pts.length - 1].x, bottom);
      fillPath.closePath();
      const gradient = ctx.createLinearGradient(0, pad.t, 0, bottom);
      gradient.addColorStop(0, fillTop);
      gradient.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = gradient;
      ctx.fill(fillPath);

      const line = new Path2D();
      line.moveTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length; i += 1) {
        const prev = pts[i - 1];
        const cur = pts[i];
        const midX = (prev.x + cur.x) / 2;
        line.bezierCurveTo(midX, prev.y, midX, cur.y, cur.x, cur.y);
      }
      ctx.strokeStyle = lineColor;
      ctx.lineWidth = 1.8;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.stroke(line);

      const last = pts[pts.length - 1];
      ctx.beginPath();
      ctx.arc(last.x, last.y, 2.6, 0, Math.PI * 2);
      ctx.fillStyle = lineColor;
      ctx.fill();
      ctx.strokeStyle = "#0c1116";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    strokeSeries("tx", "#a9bb95", "rgba(169,187,149,0.13)");
    strokeSeries("rx", "#e2674c", "rgba(226,103,76,0.15)");

    // time axis labels
    ctx.fillStyle = "#857f71";
    ctx.font = '10px "Golos Text", ui-sans-serif, system-ui, sans-serif';
    ctx.textBaseline = "alphabetic";
    ctx.textAlign = "left";
    ctx.fillText(`−${shortRange(state.rangeMinutes)}`, pad.l, H - 6);
    ctx.textAlign = "center";
    ctx.fillText(`−${shortRange(Math.max(Math.round(state.rangeMinutes / 2), 1))}`, W / 2, H - 6);
    ctx.textAlign = "right";
    ctx.fillText("сейчас", W - pad.r, H - 6);
  }

  // ------------------------------------------------------------------ logs

  function renderLogs() {
    const log = state.logs || { path: "", available: false, lines: [] };
    const lines = log.lines || [];
    const pathText = log.path || "";
    const miniPath = $("#miniLogPath");
    if (miniPath) {
      miniPath.textContent = pathText ? `${pathText}${log.available ? "" : " (не найден)"}` : "журнал демона";
    }
    const logPathLabel = $("#logPathLabel");
    if (logPathLabel) {
      logPathLabel.textContent = pathText
        ? `${pathText}${log.available ? "" : " · файл ещё не создан"}`
        : "Для этого профиля не задан путь к журналу.";
    }
    const mini = $("#miniLog");
    if (mini) {
      if (!lines.length) {
        mini.textContent = log.available
          ? "Журнал пуст."
          : "Файла журнала ещё нет. Демон пишет в <ctl>.log при запуске через quick up или панель.";
      } else {
        mini.textContent = lines.slice(-14).join("\n");
        mini.scrollTop = mini.scrollHeight;
      }
    }
    const full = $("#fullLog");
    if (full) {
      full.textContent = lines.length ? lines.join("\n") : "Записей пока нет.";
      const follow = $("#followTail");
      if (follow && follow.checked) full.scrollTop = full.scrollHeight;
    }
  }

  async function loadLogs(force = false) {
    const now = Date.now();
    if (!force && now - state.lastLogFetch < 1500) return;
    state.lastLogFetch = now;
    try {
      const data = await api("/api/logs?lines=400");
      state.logs = data || { path: "", available: false, lines: [] };
      renderLogs();
    } catch (err) {
      state.logs = { path: "", available: false, lines: [`Не удалось загрузить журнал: ${err.message}`] };
      renderLogs();
    }
  }

  // ------------------------------------------------------------------ configuration form

  let fieldSeq = 0;
  function nextId() {
    fieldSeq += 1;
    return `f${fieldSeq}`;
  }

  function fieldWrap(label, control, help, extraClass = "", span = false) {
    const id = nextId();
    control.id = id;
    const children = [];
    if (label) children.push(h("label", { class: "field-label", for: id, text: label }));
    children.push(control);
    if (help) children.push(h("div", { class: "help", text: help }));
    return h("div", { class: `field ${extraClass}${span ? " span-2" : ""}`.trim() }, children);
  }

  function textField(opts) {
    const input = h("input", {
      type: opts.type || "text",
      value: opts.value === undefined || opts.value === null ? "" : String(opts.value),
      placeholder: opts.placeholder || "",
      class: opts.mono ? "mono" : "",
      min: opts.min,
      max: opts.max,
      step: opts.step,
      autocomplete: "off",
      spellcheck: "false",
      "data-key": opts.key,
      "data-kind": opts.type || "text",
      "data-label": opts.label,
    });
    return fieldWrap(opts.label, input, opts.help, "", opts.span);
  }

  function selectField(opts) {
    const select = h("select", {
      "data-key": opts.key,
      "data-kind": "select",
      "data-label": opts.label,
    });
    for (const [value, label] of opts.options) {
      const opt = h("option", { value, text: label });
      opt.selected = String(value) === String(opts.value ?? "");
      select.append(opt);
    }
    return fieldWrap(opts.label, select, opts.help, "", opts.span);
  }

  function textareaField(opts) {
    const ta = h("textarea", {
      class: opts.mono ? "mono" : "",
      placeholder: opts.placeholder || "",
      spellcheck: "false",
      rows: opts.rows || 6,
      "data-key": opts.key,
      "data-kind": "text",
      "data-label": opts.label,
    });
    ta.value = opts.value || "";
    return fieldWrap(opts.label, ta, opts.help, "", opts.span);
  }

  function checkField(opts) {
    const input = h("input", {
      type: "checkbox",
      checked: Boolean(opts.checked),
      "data-key": opts.key,
      "data-kind": "check",
      "data-label": opts.label,
      "data-controls": opts.controls || null,
    });
    const card = h("label", { class: "check-card" }, [
      input,
      h("span", {}, [h("strong", { text: opts.label }), opts.help ? h("small", { text: opts.help }) : null]),
    ]);
    return h("div", { class: `field checkbox-field${opts.span ? " span-2" : ""}` }, [card]);
  }

  function section(title, desc, children) {
    return h("section", { class: "cfg-section card" }, [
      h("div", { class: "cfg-section-head" }, [
        h("div", {}, [h("h2", { text: title }), desc ? h("p", { text: desc }) : null]),
      ]),
      ...children,
    ]);
  }

  function grid(...fields) {
    return h("div", { class: "field-grid" }, fields);
  }

  function group(name, children) {
    return h("div", { class: "subfields", "data-group": name }, [grid(...children)]);
  }

  function shapingFields(s) {
    const sh = s || {};
    return [
      selectField({
        key: "shaping.padding",
        label: "Политика добивки",
        value: sh.padding || "",
        options: [
          ["", "нет (по умолчанию)"],
          ["none", "none"],
          ["pad", "pad · фиксированный размер"],
          ["bucket", "bucket · кратно размеру"],
          ["random", "random · случайный хвост"],
          ["web", "web · размеры как у TLS"],
        ],
        help: "Распределение размеров кадров на проводе. У сервера и клиента может отличаться.",
      }),
      textField({ key: "shaping.pad_to", label: "Добивать до (байт)", type: "number", value: sh.pad_to || 0, min: 0, help: "Используется политикой pad." }),
      textField({ key: "shaping.bucket", label: "Шаг bucket (байт)", type: "number", value: sh.bucket || 0, min: 0, help: "Округляет размер кадра вверх до кратного." }),
      textField({ key: "shaping.rand_max", label: "Случайный хвост, максимум (байт)", type: "number", value: sh.rand_max || 0, min: 0, help: "Максимальная длина случайной добивки." }),
      textField({ key: "shaping.decoy_interval_s", label: "Интервал пустышек (секунд)", type: "number", value: sh.decoy_interval_s || 0, min: 0, help: "Фоновый трафик в простое; 0 выключает." }),
      textField({ key: "shaping.jitter_max_ms", label: "Джиттер, максимум (мс)", type: "number", value: sh.jitter_max_ms || 0, min: 0, help: "Случайная задержка перед отправкой." }),
      textField({ key: "shaping.pacing_mbps", label: "Ограничение скорости (Мбит/с)", type: "number", value: sh.pacing_mbps || 0, min: 0, help: "Необязательный token-bucket для исходящих данных; 0 выключает." }),
    ];
  }

  // Dashboard presets mirror `vibe-vpn setup -mode game|stealth`: game strips
  // every added delay and picks UDP explicitly on the client, stealth restores
  // the camouflage shaping. Only the form is touched; the operator still saves.
  const CONFIG_PRESETS = {
    game: {
      client: {
        transport: "udp",
        shaping: { padding: "", pad_to: 0, bucket: 0, rand_max: 0, decoy_interval_s: 0, jitter_max_ms: 0, pacing_mbps: 0 },
      },
      server: {
        shaping: { padding: "", pad_to: 0, bucket: 0, rand_max: 0, decoy_interval_s: 0, jitter_max_ms: 0, pacing_mbps: 0 },
      },
    },
    stealth: {
      client: {
        transport: "",
        shaping: { padding: "web", pad_to: 0, bucket: 0, rand_max: 0, decoy_interval_s: 2, jitter_max_ms: 20, pacing_mbps: 0 },
      },
      server: {
        shaping: { padding: "bucket", pad_to: 0, bucket: 128, rand_max: 0, decoy_interval_s: 2, jitter_max_ms: 0, pacing_mbps: 0 },
      },
    },
  };

  function applyPreset(role, name) {
    const form = $("#configForm");
    if (!form) return;
    const preset = CONFIG_PRESETS[name] && CONFIG_PRESETS[name][role];
    if (!preset) return;
    const set = (key, value) => {
      const el = form.querySelector(`[data-key="${key}"]`);
      if (!el) return;
      if (el.type === "checkbox") el.checked = Boolean(value);
      else el.value = String(value);
    };
    if (Object.prototype.hasOwnProperty.call(preset, "transport")) {
      set("transport", preset.transport);
    }
    for (const [field, value] of Object.entries(preset.shaping)) {
      set(`shaping.${field}`, value);
    }
    setDirty(true);
    toast(name === "game" ? "Пресет «Игра»: UDP, без добивки, джиттера и пустышек" : "Пресет «Скрытность»: добивка, джиттер и пустышки");
  }

  function presetRow(role) {
    return h("div", { class: "preset-row" }, [
      h("span", { class: "preset-label", text: "Пресет:" }),
      h("button", { class: "btn outline small", type: "button", onclick: () => applyPreset(role, "game") }, ["Игра"]),
      h("button", { class: "btn outline small", type: "button", onclick: () => applyPreset(role, "stealth") }, ["Скрытность"]),
      h("span", { class: "preset-note", text: "Игра — UDP и нулевые задержки; скрытность — добивка и фоновый шум. Не забудьте сохранить." }),
    ]);
  }

  function keyStatusSection(privateSet, encrypted, extraNode) {
    const pills = [];
    if (privateSet) {
      pills.push(h("span", { class: `kv-pill ${encrypted ? "ok" : "warn"}`, text: encrypted ? "закрытый ключ · зашифрован" : "закрытый ключ · открытый файл" }));
    } else {
      pills.push(h("span", { class: "kv-pill warn", text: "закрытый ключ · не найден" }));
    }
    if (extraNode) pills.push(extraNode);
    return section(
      "Ключи",
      "Секреты не отправляются в браузер и сохраняются как есть. Для смены ключей используйте vibe-vpn keygen, enroll или setup.",
      [h("div", { class: "key-strip" }, pills)]
    );
  }

  function renderClientConfig(c) {
    const tlsOn = Boolean(c.tls);
    const tls = c.tls || {};
    const desync = c.desync || null;
    const desyncOn = Boolean(desync && desync.enabled);
    const d = desync || {};

    const conn = section("Подключение", "Куда подключается клиент и как выбирает транспорт.", [
      grid(
        textField({ key: "server", label: "Адрес сервера", value: c.server, placeholder: "vpn.example.com:443", mono: true, help: "Основной host:port для TLS и, если не переопределён, UDP." }),
        selectField({
          key: "transport",
          label: "Транспорт",
          value: c.transport || "",
          options: [
            ["", "авто · TLS → raw → UDP"],
            ["udp", "только udp"],
            ["tls", "только tls"],
            ["raw", "только raw TCP"],
          ],
          help: "Явный выбор фиксирует один транспорт.",
        }),
        textField({ key: "udp_server", label: "Свой адрес UDP", value: c.udp_server, placeholder: "host:4433", mono: true, help: "Необязательно, если UDP слушает на другом порту, чем сервер." }),
        textField({ key: "raw_server", label: "Резервный raw TCP", value: c.raw_server, placeholder: "host:4444", mono: true, help: "Необязательный голый TCP для ротации транспортов." }),
        textField({ key: "mtu", label: "MTU туннеля", type: "number", value: c.mtu, min: 576, max: 65535, help: "MTU интерфейса IPv4 и IPv6 внутри туннеля." }),
        textField({ key: "stats_interval", label: "Интервал статистики (секунд)", type: "number", value: c.stats_interval, min: 1, help: "Как часто демон пишет счётчики в журнал." })
      ),
    ]);

    const session = section("Сессия и маршруты", "Таймеры, ротация ключей и поведение маршрутов на машине.", [
      grid(
        textField({ key: "keepalive_interval", label: "Keepalive, интервал (секунд)", type: "number", value: c.keepalive_interval, min: 1 }),
        textField({ key: "session_timeout", label: "Таймаут сессии (секунд)", type: "number", value: c.session_timeout, min: 1 }),
        textField({ key: "rekey_after_seconds", label: "Ротация ключей через (секунд)", type: "number", value: c.rekey_after_seconds, min: 1 }),
        textField({ key: "rekey_after_packets", label: "Ротация ключей после пакетов", type: "number", value: c.rekey_after_packets, min: 1 }),
        checkField({ key: "setup_routing", label: "Настроить маршруты", checked: c.setup_routing, help: "Маршрут по умолчанию в туннель (нужен root/Администратор)." }),
        checkField({ key: "setup_dns", label: "DNS через туннель", checked: c.setup_dns, help: "Переключить резолвер на шлюз туннеля." }),
        checkField({ key: "kill_switch", label: "Kill switch", checked: c.kill_switch, help: "Fail closed в Linux: выпускать только loopback, туннель и адреса сервера." })
      ),
    ]);

    const tlsSection = section("TLS-камуфляж", "TLS-транспорт с ClientHello как у браузера через uTLS.", [
      grid(
        checkField({ key: "tls_enabled", label: "Включить TLS-транспорт", checked: tlsOn, controls: "tls", help: "Нужен файл CA или insecure=true. Server name идёт в SNI и проверку сертификата." })
      ),
      group("tls", [
        textField({ key: "tls.server_name", label: "Server name (SNI)", value: tls.server_name, placeholder: "vpn.example.com", mono: true }),
        textField({ key: "tls.ca", label: "Путь к CA-сертификату", value: tls.ca, placeholder: "/etc/vibe-vpn/server.crt", mono: true }),
        selectField({
          key: "tls.fingerprint",
          label: "Отпечаток ClientHello",
          value: tls.fingerprint || "",
          options: [
            ["", "chrome (по умолчанию)"],
            ["chrome", "chrome"],
            ["firefox", "firefox"],
            ["legacy", "legacy · Go TLS + ALPN"],
          ],
        }),
        checkField({ key: "tls.insecure", label: "Не проверять сертификат", checked: tls.insecure, help: "Только для экспериментов с пиннингом на доверенном пути." })
      ]),
    ]);

    const desyncSection = section("DPI desync (zapret)", "Провести собственный TCP-поток туннеля через zapret, чтобы обойти сигнатуры DPI.", [
      grid(
        checkField({ key: "desync.enabled", label: "Включить DPI desync", checked: desyncOn, controls: "desync", help: "Нужны root/Администратор и собранный бинарь zapret." })
      ),
      group("desync", [
        textField({ key: "desync.nfqws", label: "Путь к nfqws / winws", value: d.nfqws, placeholder: "/usr/local/bin/nfqws2", mono: true }),
        textField({ key: "desync.strategy", label: "Стратегия zapret2", value: d.strategy, placeholder: "multisplit:pos=1", mono: true }),
        textField({ key: "desync.lua_dir", label: "Каталог lua zapret2", value: d.lua_dir, placeholder: "/usr/local/share/zapret2/lua", mono: true }),
        textField({ key: "desync.dpi_desync", label: "Legacy dpi_desync", value: d.dpi_desync, placeholder: "split2", mono: true }),
        textField({ key: "desync.split_pos", label: "Legacy split_pos", value: d.split_pos, placeholder: "2", mono: true }),
        textField({ key: "desync.fooling", label: "Legacy fooling", value: d.fooling, placeholder: "badseq", mono: true })
      ]),
    ]);

    const shaping = section("Формирование трафика", "Добивка, джиттер, фоновые кадры и ограничение скорости.", [presetRow("client"), grid(...shapingFields(c.shaping))]);

    const endpoints = section("Сокеты и диагностика", "Локальный сокет управления и метрики. Оба должны оставаться на loopback.", [
      grid(
        textField({ key: "ctl", label: "Сокет управления", value: c.ctl, placeholder: "client.sock", mono: true, help: "Используется status, quick и этой панелью." }),
        textField({ key: "metrics", label: "Метрики", value: c.metrics, placeholder: "127.0.0.1:9090", mono: true, help: "Только loopback; пусто — /metrics выключен." })
      ),
    ]);

    const pub = h("span", { class: "kv-pill", text: `публичный ключ сервера · ${c.server_public_key || "не задан"}` });
    const keys = keyStatusSection(c.private_key_set, c.private_key_encrypted, pub);
    return [conn, session, tlsSection, desyncSection, shaping, endpoints, keys];
  }

  function renderServerConfig(c) {
    const tlsOn = Boolean(c.tls);
    const tls = c.tls || {};
    const rawOn = Boolean(c.raw);
    const raw = c.raw || {};
    const peersText = (c.peers || []).join("\n");

    const listener = section("Слушатель и интерфейс", "UDP-слушатель, опциональные TLS/raw, интерфейс TUN и NAT.", [
      grid(
        textField({ key: "listen", label: "UDP-адрес", value: c.listen, placeholder: "0.0.0.0:4433", mono: true }),
        selectField({
          key: "transport",
          label: "Транспорт",
          value: c.transport || "",
          options: [
            ["", "авто · все настроенные транспорты"],
            ["udp", "только udp"],
            ["tls", "только tls"],
            ["raw", "только raw TCP"],
          ],
        }),
        textField({ key: "interface", label: "Интерфейс TUN", value: c.interface, placeholder: "vpn0", mono: true }),
        textField({ key: "outbound_interface", label: "Внешний интерфейс", value: c.outbound_interface, placeholder: "eth0", mono: true }),
        textField({ key: "mtu", label: "MTU туннеля", type: "number", value: c.mtu, min: 576, max: 65535 }),
        checkField({ key: "nat", label: "NAT / masquerade", checked: c.nat, help: "Установить правило nftables для выхода клиентов в интернет." })
      ),
    ]);

    const addressing = section("Адресация и DNS", "Пулы адресов клиентов и необязательный DNS на шлюзе.", [
      grid(
        textField({ key: "subnet", label: "Подсеть IPv4", value: c.subnet, placeholder: "10.77.0.0/16", mono: true }),
        textField({ key: "subnet6", label: "Подсеть IPv6", value: c.subnet6, placeholder: "fd00:77::/64", mono: true, help: "Пусто — IPv6 не выдаётся." }),
        textField({ key: "dns", label: "Внешний DNS", value: c.dns, placeholder: "1.1.1.1:53", mono: true, help: "Если задан, сервер отвечает на DNS шлюза туннеля :53." }),
        textField({ key: "stats_interval", label: "Интервал статистики (секунд)", type: "number", value: c.stats_interval, min: 1 })
      ),
    ]);

    const limits = section("Лимиты сессий", "Таймауты, частота ротации ключей у клиентов и пул до аутентификации.", [
      grid(
        textField({ key: "keepalive_interval", label: "Keepalive, интервал (секунд)", type: "number", value: c.keepalive_interval, min: 1 }),
        textField({ key: "session_timeout", label: "Таймаут сессии (секунд)", type: "number", value: c.session_timeout, min: 1 }),
        textField({ key: "max_sessions", label: "Максимум сессий", type: "number", value: c.max_sessions, min: 1 }),
        textField({ key: "max_pending_handshakes", label: "Максимум рукопожатий в ожидании", type: "number", value: c.max_pending_handshakes, min: 1 })
      ),
    ]);

    const tlsSection = section("Транспорты TLS и raw TCP", "Опциональные TLS-камуфляж и голый TCP-слушатель в дополнение к UDP.", [
      grid(
        checkField({ key: "tls_enabled", label: "Включить TLS-слушатель", checked: tlsOn, controls: "tls", help: "Нужны сертификат и ключ от vibe-vpn certgen." })
      ),
      group("tls", [
        textField({ key: "tls.listen", label: "TLS-адрес", value: tls.listen, placeholder: "0.0.0.0:443", mono: true }),
        textField({ key: "tls.cert", label: "Путь к сертификату", value: tls.cert, placeholder: "/etc/vibe-vpn/server.crt", mono: true }),
        textField({ key: "tls.key", label: "Путь к ключу", value: tls.key, placeholder: "/etc/vibe-vpn/server.key", mono: true }),
        textField({ key: "tls.fake_root", label: "Каталог сайта-приманки", value: tls.fake_root, placeholder: "/var/www/site", mono: true, help: "Статика для браузеров и проб на TLS-порту." })
      ]),
      grid(
        checkField({ key: "raw_enabled", label: "Включить raw TCP-слушатель", checked: rawOn, controls: "raw", help: "Без баннера, случайные байты пробам; клиенты ходят через raw_server." })
      ),
      group("raw", [
        textField({ key: "raw.listen", label: "Raw TCP-адрес", value: raw.listen, placeholder: "0.0.0.0:4444", mono: true })
      ]),
    ]);

    const shaping = section("Формирование трафика", "Добивка, джиттер, фоновые кадры и ограничение скорости на отправке.", [presetRow("server"), grid(...shapingFields(c.shaping))]);

    const peers = section("Допуск клиентов", "Если список не пуст, проходят только клиенты с указанными статическими публичными ключами.", [
      textareaField({
        key: "peers",
        label: "Разрешённые публичные ключи клиентов",
        value: peersText,
        placeholder: "по одному base64-ключу клиента на строку",
        help: "Один ключ на строку. Пусто — разрешён любой аутентифицированный клиент. SIGHUP перечитывает список без перезапуска.",
        mono: true,
        rows: 7,
      }),
    ]);

    const endpoints = section("Сокеты и диагностика", "Локальный сокет управления и метрики. Оба должны оставаться на loopback.", [
      grid(
        textField({ key: "ctl", label: "Сокет управления", value: c.ctl, placeholder: "/run/vibe-vpn/server.sock", mono: true }),
        textField({ key: "metrics", label: "Метрики", value: c.metrics, placeholder: "127.0.0.1:9090", mono: true, help: "Только loopback; пусто — /metrics выключен." })
      ),
    ]);

    const keys = keyStatusSection(c.private_key_set, c.private_key_encrypted, null);
    return [listener, addressing, limits, tlsSection, shaping, peers, endpoints, keys];
  }

  function renderConfigForm() {
    const form = $("#configForm");
    if (!form) return;
    form.replaceChildren();
    if (!state.config) {
      form.append(h("div", { class: "panel empty", text: "Настройки ещё не загружены." }));
      return;
    }
    if (state.role === "server") {
      form.append(...renderServerConfig(state.config));
    } else {
      form.append(...renderClientConfig(state.config));
    }
    setDirty(false);
    syncAllGroups();
    form.querySelectorAll("input, select, textarea").forEach((el) => {
      el.addEventListener("input", () => setDirty(true));
      el.addEventListener("change", () => setDirty(true));
    });
    form.querySelectorAll("input[data-controls]").forEach((el) => {
      el.addEventListener("change", syncAllGroups);
    });
  }

  function syncAllGroups() {
    const form = $("#configForm");
    if (!form) return;
    form.querySelectorAll("input[data-controls]").forEach((cb) => {
      const name = cb.dataset.controls;
      const container = form.querySelector(`[data-group="${name}"]`);
      if (!container) return;
      const enabled = cb.checked;
      container.classList.toggle("disabled", !enabled);
      container.querySelectorAll("input, select, textarea").forEach((el) => {
        el.disabled = !enabled;
      });
    });
  }

  function collectConfig() {
    const form = $("#configForm");
    if (!form) throw new Error("Форма настроек недоступна");
    const result = {};
    let tlsEnabled = false;
    let rawEnabled = false;
    form.querySelectorAll("[data-key]").forEach((el) => {
      const key = el.dataset.key;
      const kind = el.dataset.kind;
      if (key === "tls_enabled") {
        tlsEnabled = el.checked;
        return;
      }
      if (key === "raw_enabled") {
        rawEnabled = el.checked;
        return;
      }
      let value;
      if (kind === "check") {
        value = el.checked;
      } else if (kind === "number") {
        const rawValue = el.value.trim();
        value = rawValue === "" ? 0 : Number(rawValue);
        if (!Number.isFinite(value)) {
          throw new Error(`Некорректное число в поле «${el.dataset.label || key}»`);
        }
      } else {
        value = el.value;
      }
      setPath(result, key, value);
    });

    if (state.role === "server") {
      result.tls = tlsEnabled ? (result.tls || {}) : null;
      result.raw = rawEnabled ? (result.raw || {}) : null;
      result.peers = String(result.peers || "")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
    } else {
      result.tls = tlsEnabled ? (result.tls || {}) : null;
      const originalDesync = state.config ? state.config.desync : null;
      const desyncObj = result.desync || {};
      const hasDesyncData =
        Boolean(originalDesync) ||
        Boolean(desyncObj.enabled) ||
        ["nfqws", "strategy", "lua_dir", "dpi_desync", "split_pos", "fooling"].some((k) => String(desyncObj[k] || "").trim() !== "");
      if (hasDesyncData) {
        result.desync = desyncObj;
      } else {
        delete result.desync;
      }
    }
    return result;
  }

  function setPath(obj, path, value) {
    const parts = path.split(".");
    let cur = obj;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const part = parts[i];
      if (!cur[part] || typeof cur[part] !== "object") cur[part] = {};
      cur = cur[part];
    }
    cur[parts[parts.length - 1]] = value;
  }

  function setConfigBusy(busy) {
    const save = $("#saveCfgBtn");
    const reload = $("#reloadCfgBtn");
    if (save) save.disabled = busy;
    if (reload) reload.disabled = busy;
  }

  async function saveConfig() {
    if (!state.config) return;
    let payload;
    try {
      payload = collectConfig();
    } catch (err) {
      configToast(err.message, true);
      toast(err.message, true);
      return;
    }
    setConfigBusy(true);
    try {
      const res = await api("/api/config", { method: "POST", body: JSON.stringify(payload) });
      state.config = res.config;
      renderConfigForm();
      renderOverview();
      configToast("Настройки сохранены. Переподключите туннель, чтобы применить изменения.", false);
      toast("Настройки сохранены", false);
      loadLogs(true);
    } catch (err) {
      configToast(err.message, true);
      toast(err.message, true);
    } finally {
      setConfigBusy(false);
    }
  }

  async function loadConfig(showError = true) {
    if (state.loading) return;
    state.loading = true;
    try {
      const res = await api("/api/config");
      state.role = res.role || state.role;
      state.config = res.config;
      renderHeader();
      renderConfigForm();
      renderOverview();
      if (showError) toast("Настройки перечитаны", false);
    } catch (err) {
      if (showError) {
        configToast(`Не удалось прочитать настройки: ${err.message}`, true);
        toast(`Ошибка настроек: ${err.message}`, true);
      }
    } finally {
      state.loading = false;
    }
  }

  // ------------------------------------------------------------------ actions

  async function action(kind) {
    if (state.busy) return;
    state.busy = kind;
    renderOverview();
    try {
      await api(`/api/${kind}`, { method: "POST" });
      toast(kind === "connect" ? "Туннель запущен" : "Туннель остановлен", false);
    } catch (err) {
      toast(err.message, true);
    } finally {
      state.busy = null;
      await pollStatus(true);
      loadLogs(true);
      loadHistory(true);
    }
  }

  async function pollStatus(once = false) {
    if (state.polling) return;
    state.polling = true;
    try {
      const ov = await api("/api/status");
      state.overview = ov;
      if (ov.role) state.role = ov.role;
      state.configPath = ov.config_path || state.configPath;
      updateRates(ov.status);
      renderHeader();
      if (!state.config) {
        await loadConfig(false);
      }
      renderOverview();
    } catch (err) {
      const fallback = {
        role: state.role || "client",
        config_path: state.configPath,
        status: {
          connected: false,
          error: `API панели недоступен: ${err.message}`,
          metrics: {},
          updatedAt: new Date().toISOString(),
        },
      };
      state.overview = fallback;
      updateRates(fallback.status);
      renderOverview();
    } finally {
      state.polling = false;
      if (!once) window.setTimeout(pollStatus, 1000);
    }
    if (!once) {
      if (Date.now() - state.lastLogFetch > 1700) loadLogs();
      if (Date.now() - state.lastHistoryFetch > 4500) loadHistory();
    }
    if ((state.role || "client") === "server") loadClients();
  }

  // ------------------------------------------------------------------ wiring

  function init() {
    const clock = $("#clock");
    const tick = () => {
      if (clock) clock.textContent = fmtTime(new Date());
    };
    tick();
    window.setInterval(tick, 1000);

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => setTab(btn.dataset.tab));
    });
    document.querySelectorAll("[data-goto]").forEach((btn) => {
      btn.addEventListener("click", () => setTab(btn.dataset.goto));
    });
    const brandLink = document.querySelector("[data-tab-link]");
    if (brandLink) {
      brandLink.addEventListener("click", (ev) => {
        ev.preventDefault();
        setTab("overview");
      });
    }

    const connectBtn = $("#connectBtn");
    const disconnectBtn = $("#disconnectBtn");
    if (connectBtn) connectBtn.addEventListener("click", () => action("connect"));
    if (disconnectBtn) disconnectBtn.addEventListener("click", () => action("disconnect"));

    const saveBtn = $("#saveCfgBtn");
    const reloadBtn = $("#reloadCfgBtn");
    if (saveBtn) saveBtn.addEventListener("click", saveConfig);
    if (reloadBtn) reloadBtn.addEventListener("click", () => loadConfig(true));

    const copyBtn = $("#copyRaw");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const text = ($("#rawStatus") && $("#rawStatus").textContent) || "";
        try {
          await navigator.clipboard.writeText(text);
          toast("Снимок статуса скопирован", false);
        } catch (_err) {
          toast("Буфер обмена недоступен в этом контексте браузера", true);
        }
      });
    }

    const refreshLogs = $("#refreshLogsBtn");
    if (refreshLogs) refreshLogs.addEventListener("click", () => loadLogs(true));
    const refreshClients = $("#refreshClientsBtn");
    if (refreshClients) refreshClients.addEventListener("click", () => loadClients(true));
    document.querySelectorAll(".range-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const minutes = Number(btn.dataset.range) || 60;
        state.rangeMinutes = minutes;
        document.querySelectorAll(".range-chip").forEach((b) => b.classList.toggle("active", b === btn));
        loadHistory(true);
      });
    });
    const follow = $("#followTail");
    if (follow) {
      follow.addEventListener("change", () => {
        if (follow.checked) {
          const full = $("#fullLog");
          if (full) full.scrollTop = full.scrollHeight;
        }
      });
    }

    window.addEventListener("resize", () => window.requestAnimationFrame(drawChart));
    if (typeof ResizeObserver !== "undefined") {
      const wrap = document.querySelector(".chart-wrap");
      if (wrap) {
        new ResizeObserver(() => window.requestAnimationFrame(drawChart)).observe(wrap);
      }
    }
    window.addEventListener("beforeunload", (ev) => {
      if (!state.dirty) return undefined;
      ev.preventDefault();
      ev.returnValue = "";
      return "";
    });

    renderHeader();
    renderOverview();
    drawChart();
    loadConfig(false).then(() => pollStatus());
    loadLogs(true);
    loadHistory(true);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
