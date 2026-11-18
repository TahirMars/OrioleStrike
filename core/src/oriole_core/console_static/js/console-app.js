
const tokenKey = "oriole_admin_token";
const AUTO_REFRESH_KEY = "oriole_console_auto_refresh";
const AUTO_REFRESH_MS = 5000;
let currentPanel = "overview";
let autoRefreshTimer = null;
let autoRefreshBusy = false;
let lastAutoRefreshAt = "";
let sessionsCache = [];
let sessionGroupsCache = [];
let sessionActorIpCounts = {};
let sessionFilter = "all";
let sessionAggByIp = true;
let sessionGroupOpen = new Set();
let sessionGroupMembers = new Map();
let sessionListCache = [];
let sessionPage = { limit: 50, offset: 0, total: 0, session_total: 0, counts: { all: 0 } };
let eventsCache = [];
let eventListCache = [];
let eventPage = { limit: 50, offset: 0, total: 0 };
let activityView = "sessions"; // sessions | events
let counterView = "approvals"; // approvals | loot
let intelView = "hosts"; // hosts | subs | alerts
let approvalsCache = [];
let approvalPage = { limit: 50, offset: 0, total: 0, counts: { all: 0, pending: 0, approved: 0, denied: 0 } };
let lootPage = { limit: 50, offset: 0, total: 0 };
let intelCache = [];
let intelHostsCache = [];
let intelFilter = "all";
let intelWorkspace = null;
let intelCurrentId = null;
let intelCurrentHostIp = null;
let intelSources = [];
let approvalFilter = "all";
let lootCache = [];
const INTEL_CLASS_LABELS = {
  ai_security: "AI威胁",
  threat: "其他威胁",
  research: "安全研究",
  ai: "AI工作区",
  useful: "其他资料",
  irrelevant: "无关",
  unclassified: "尚未分类",
};
const INTEL_MGMT_LABELS = {
  pending: "待处理",
  monitor: "监控中",
  paused: "已暂停",
  excluded: "已排除",
};
const INTEL_ALERT_LABELS = {
  fingerprint_changed: "指纹变化",
  fingerprint_vanished: "指纹消失",
  vanished: "目标不可达",
  fetch_failed: "核验失败",
  candidate_missing: "候选缺失",
  honeynet_link_suggest: "建议关联蜜网",
};

const pageLoaders = {
  overview: () => loadOverview(),
  activity: () => refreshActivity(),
  intel: () => loadIntelPage(),
  counter: () => refreshCounter(),
  nodes: () => loadNodes(),
  config: () => loadConfig(),
  plugins: () => loadPlugins(),
  audit: () => loadAudit(),
};

document.getElementById("nav").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-panel]");
  if (!btn) return;
  showPanel(btn.dataset.panel);
});
document.getElementById("sessionSearch").addEventListener("input", () => {
  sessionPage.offset = 0;
  debounceSearch("sessions", () => loadSessions().catch(showTopError));
});
document.getElementById("sessionSince").addEventListener("change", () => {
  sessionPage.offset = 0;
  loadSessions().catch(showTopError);
});
document.getElementById("sessionUntil").addEventListener("change", () => {
  sessionPage.offset = 0;
  loadSessions().catch(showTopError);
});
document.getElementById("eventSearch").addEventListener("input", () => {
  eventPage.offset = 0;
  debounceSearch("events", () => loadEvents().catch(showTopError));
});
document.getElementById("eventSince").addEventListener("change", () => {
  eventPage.offset = 0;
  loadEvents().catch(showTopError);
});
document.getElementById("eventUntil").addEventListener("change", () => {
  eventPage.offset = 0;
  loadEvents().catch(showTopError);
});
document.getElementById("approvalSearch").addEventListener("input", () => {
  approvalPage.offset = 0;
  debounceSearch("approvals", () => loadApprovals().catch(showTopError));
});
document.getElementById("lootSearch").addEventListener("input", () => {
  lootPage.offset = 0;
  debounceSearch("loot", () => loadL4Loot().catch(showTopError));
});
document.getElementById("intelSearch").addEventListener("input", () => renderIntel());
document.getElementById("autoRefreshToggle").addEventListener("change", (e) => {
  setAutoRefresh(Boolean(e.target.checked));
});
document.addEventListener("visibilitychange", () => {
  // Hidden tabs pause; returning triggers an immediate pull of the active panel.
  if (!document.hidden && autoRefreshEnabled()) {
    tickAutoRefresh(true).catch(() => {});
  }
  syncAutoRefreshNote();
});

function autoRefreshEnabled() {
  const v = localStorage.getItem(AUTO_REFRESH_KEY);
  // Migrate older events-only preference.
  if (v == null) {
    const legacy = localStorage.getItem("oriole_events_auto_refresh");
    if (legacy === "0") return false;
  }
  // Default ON so live attacker ops appear without manual refresh.
  return v !== "0";
}
function setAutoRefresh(on) {
  localStorage.setItem(AUTO_REFRESH_KEY, on ? "1" : "0");
  syncAutoRefreshUi();
  scheduleAutoRefresh();
}
function syncAutoRefreshUi() {
  const box = document.getElementById("autoRefreshToggle");
  if (box) box.checked = autoRefreshEnabled();
  syncAutoRefreshNote();
}
function syncAutoRefreshNote() {
  const note = document.getElementById("autoRefreshNote");
  if (!note) return;
  if (!autoRefreshEnabled()) {
    note.textContent = "自动刷新关闭";
    return;
  }
  if (document.hidden) {
    note.textContent = "已暂停（标签页隐藏）";
    return;
  }
  const panel = currentPanel || "—";
  note.textContent = lastAutoRefreshAt
    ? `全部页面 · 5s · ${panel} · ${lastAutoRefreshAt}`
    : `全部页面 · 5s · ${panel}`;
}
function scheduleAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
  if (!autoRefreshEnabled()) {
    syncAutoRefreshNote();
    return;
  }
  autoRefreshTimer = setInterval(() => {
    tickAutoRefresh(false).catch(() => {});
  }, AUTO_REFRESH_MS);
  syncAutoRefreshNote();
}
async function tickAutoRefresh(force) {
  if (!autoRefreshEnabled() || document.hidden || (autoRefreshBusy && !force)) return;
  autoRefreshBusy = true;
  try {
    const loader = pageLoaders[currentPanel];
    await Promise.all([
      loadHealth().catch(() => {}),
      loader
        ? Promise.resolve(loader({ quiet: true })).catch(() => {})
        : Promise.resolve(),
    ]);
    const now = new Date();
    lastAutoRefreshAt = `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}:${String(now.getSeconds()).padStart(2, "0")}`;
    syncAutoRefreshNote();
  } finally {
    autoRefreshBusy = false;
  }
}

function applyPanel(id) {
  currentPanel = id;
  document.querySelectorAll(".nav button[data-panel], #navDrawerNav button[data-panel]").forEach((b) => {
    b.classList.toggle("active", b.dataset.panel === id);
  });
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + id));
  if (id === "activity") syncActivityViewUi();
  if (id === "counter") syncCounterViewUi();
  if (id === "intel") syncIntelViewUi();
  const loader = pageLoaders[id];
  if (loader) loader().catch(showTopError);
  syncAutoRefreshNote();
  closeNavDrawer();
}

function showPanel(id) {
  if (id === "sessions" || id === "events") {
    activityView = id === "events" ? "events" : "sessions";
    id = "activity";
  }
  if (id === "approvals" || id === "loot") {
    counterView = id === "loot" ? "loot" : "approvals";
    id = "counter";
  }
  const run = () => applyPanel(id);
  if (typeof document.startViewTransition === "function" && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.startViewTransition(run);
  } else {
    run();
  }
}

function syncCounterViewUi() {
  const isLoot = counterView === "loot";
  document.querySelectorAll("[data-counter-view]").forEach((btn) => {
    if (btn.getAttribute("role") === "tab") {
      const on = btn.dataset.counterView === counterView;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    }
  });
  const paneA = document.getElementById("counterPaneApprovals");
  const paneL = document.getElementById("counterPaneLoot");
  if (paneA) paneA.hidden = isLoot;
  if (paneL) paneL.hidden = !isLoot;
  document.querySelectorAll("#counterActions [data-counter-view]").forEach((btn) => {
    btn.hidden = btn.dataset.counterView !== counterView;
  });
  const desc = document.getElementById("counterDesc");
  if (desc) {
    desc.textContent = isLoot
      ? "已回收平台密钥与数据库权限"
      : "按来源 IP 审批 · 武装后再看战果";
  }
}

function setCounterView(view) {
  counterView = view === "loot" ? "loot" : "approvals";
  syncCounterViewUi();
  refreshCounter().catch(showTopError);
}

function refreshCounter() {
  syncCounterViewUi();
  return counterView === "loot" ? loadL4Loot() : loadApprovals();
}

function syncIntelViewUi() {
  document.querySelectorAll("[data-intel-view]").forEach((btn) => {
    const on = btn.dataset.intelView === intelView;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-selected", on ? "true" : "false");
  });
  const map = {
    hosts: "intelPaneHosts",
    subs: "intelPaneSubs",
    alerts: "intelPaneAlerts",
  };
  Object.entries(map).forEach(([key, id]) => {
    const el = document.getElementById(id);
    if (el) el.hidden = key !== intelView;
  });
}

function setIntelView(view) {
  intelView = view === "subs" || view === "alerts" ? view : "hosts";
  syncIntelViewUi();
}

function syncActivityViewUi() {
  const isEvents = activityView === "events";
  document.querySelectorAll("[data-activity-view]").forEach((btn) => {
    const on = btn.dataset.activityView === activityView;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-selected", on ? "true" : "false");
  });
  const paneS = document.getElementById("activityPaneSessions");
  const paneE = document.getElementById("activityPaneEvents");
  if (paneS) paneS.hidden = isEvents;
  if (paneE) paneE.hidden = !isEvents;
  const agg = document.getElementById("sessionAggToggle");
  if (agg) agg.hidden = isEvents;
  document.querySelectorAll("#activityActions [data-act-view]").forEach((btn) => {
    btn.hidden = btn.dataset.actView !== activityView;
  });
  const desc = document.querySelector("#page-activity .page-head .desc");
  if (desc) {
    desc.textContent = isEvents
      ? "按时间扫全站动作 · 点会话回到对象 · 可删事件"
      : "按来源看谁来过 · 点开会话看事件时间线 · 可删会话";
  }
}

function setActivityView(view) {
  activityView = view === "events" ? "events" : "sessions";
  syncActivityViewUi();
  refreshActivity().catch(showTopError);
}

function refreshActivity() {
  syncActivityViewUi();
  return activityView === "events" ? loadEvents() : loadSessions();
}

const _searchTimers = {};
function debounceSearch(key, fn, waitMs) {
  const wait = waitMs == null ? 280 : waitMs;
  clearTimeout(_searchTimers[key]);
  _searchTimers[key] = setTimeout(fn, wait);
}
function unwrapPage(data, fallbackLimit) {
  if (Array.isArray(data)) {
    return {
      items: data,
      total: data.length,
      limit: fallbackLimit || data.length || 50,
      offset: 0,
      counts: null,
    };
  }
  const items = Array.isArray(data && data.items) ? data.items : [];
  return {
    items,
    total: Number((data && data.total) != null ? data.total : items.length) || 0,
    limit: Number((data && data.limit) != null ? data.limit : (fallbackLimit || 50)) || 50,
    offset: Number((data && data.offset) != null ? data.offset : 0) || 0,
    counts: (data && data.counts) || null,
    has_more: Boolean(data && data.has_more),
    grouped: (data && data.grouped) || null,
    session_total: Number((data && data.session_total) != null ? data.session_total : items.length) || 0,
    actor_ip_counts: (data && data.actor_ip_counts) || {},
  };
}
function renderPager(elId, pageState, onChange) {
  const el = document.getElementById(elId);
  if (!el) return;
  const limit = pageState.limit || 50;
  const total = pageState.total || 0;
  const offset = pageState.offset || 0;
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit) || 1);
  const from = total ? offset + 1 : 0;
  const to = Math.min(offset + limit, total);
  el.innerHTML = `
    <span>${from}-${to} / ${total}</span>
    <button type="button" class="pager-btn" data-pager="prev" ${page <= 1 ? "disabled" : ""}>上一页</button>
    <span>${page} / ${pages}</span>
    <button type="button" class="pager-btn" data-pager="next" ${page >= pages ? "disabled" : ""}>下一页</button>
    <select data-pager="limit" title="每页条数">
      ${[20, 50, 100, 200].map((n) => `<option value="${n}" ${n === limit ? "selected" : ""}>${n}/页</option>`).join("")}
    </select>`;
  el.onchange = (e) => {
    const sel = e.target.closest("select[data-pager=limit]");
    if (!sel) return;
    pageState.limit = Number(sel.value) || 50;
    pageState.offset = 0;
    onChange();
  };
  el.onclick = (e) => {
    const btn = e.target.closest("button[data-pager]");
    if (!btn || btn.disabled) return;
    if (btn.dataset.pager === "prev") {
      pageState.offset = Math.max(0, offset - limit);
      onChange();
    } else if (btn.dataset.pager === "next") {
      pageState.offset = offset + limit;
      onChange();
    }
  };
}

function refreshCurrent() {
  const loader = pageLoaders[currentPanel];
  return Promise.all([loadHealth(), loader ? loader() : Promise.resolve()]).catch(showTopError);
}

function showTopError(e) {
  setConnection(false, e.message || String(e));
}

function authHeaders(extra) {
  const h = Object.assign({ "Content-Type": "application/json" }, extra || {});
  const t = localStorage.getItem(tokenKey);
  if (t) h["Authorization"] = "Bearer " + t;
  return h;
}
const api = (path, opts) => {
  opts = opts || {};
  const timeoutMs = opts.timeoutMs == null ? 20000 : opts.timeoutMs;
  const userSignal = opts.signal;
  const signal = timeoutMs
    ? (userSignal ? AbortSignal.any([userSignal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs))
    : userSignal;
  const fetchOpts = Object.assign({}, opts, {
    headers: authHeaders(opts.headers || {}),
    credentials: "same-origin",
    signal,
  });
  delete fetchOpts.timeoutMs;
  return fetch(path, fetchOpts).then(async (r) => {
    if (r.status === 401) {
      localStorage.removeItem(tokenKey);
      location.href = "/console/login.html";
      throw new Error("unauthorized");
    }
    const text = await r.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    if (!r.ok) throw new Error(typeof data === "string" ? data : (data.detail || data.error || r.statusText));
    return data;
  }).catch((err) => {
    if (err instanceof DOMException && err.name === "TimeoutError") {
      throw new Error(`请求超时: ${path}`, { cause: err });
    }
    throw err;
  });
};
async function logout() {
  try { await api("/v1/auth/logout", { method: "POST" }); } catch (_) {}
  localStorage.removeItem(tokenKey);
  location.href = "/console/login.html";
}

function setConnection(ok, text) {
  const el = document.getElementById("connection");
  el.classList.toggle("offline", !ok);
  el.querySelector("span").textContent = text || (ok ? "已连接" : "离线");
}

const THEME_KEY = "oriole_console_theme";
const NAV_KEY = "oriole_console_nav_collapsed";
function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}
function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  document.documentElement.style.colorScheme = t;
  try { localStorage.setItem(THEME_KEY, t); } catch (_) {}
  const btn = document.getElementById("themeToggle");
  if (btn) {
    btn.title = t === "light" ? "切换到深色" : "切换到浅色";
    btn.setAttribute("aria-label", btn.title);
  }
}
function toggleTheme() {
  applyTheme(currentTheme() === "light" ? "dark" : "light");
}
function applyNavCollapsed(collapsed) {
  const shell = document.getElementById("shell");
  if (!shell) return;
  shell.classList.toggle("nav-collapsed", !!collapsed);
  try { localStorage.setItem(NAV_KEY, collapsed ? "1" : "0"); } catch (_) {}
  const btn = document.getElementById("navToggle");
  if (btn) btn.title = collapsed ? "展开侧栏" : "收起侧栏";
}
function toggleNav() {
  if (window.matchMedia("(max-width: 860px)").matches) {
    openNavDrawer();
    return;
  }
  const shell = document.getElementById("shell");
  applyNavCollapsed(!(shell && shell.classList.contains("nav-collapsed")));
}
function openNavDrawer() {
  const drawer = document.getElementById("navDrawer");
  if (drawer && !drawer.open) drawer.showModal();
}
function closeNavDrawer() {
  const drawer = document.getElementById("navDrawer");
  if (drawer && drawer.open) drawer.close();
}
applyTheme(currentTheme());
try {
  applyNavCollapsed(localStorage.getItem(NAV_KEY) === "1");
} catch (_) {
  applyNavCollapsed(false);
}

function chip(name, on, tip) {
  const state = on ? "开" : "关";
  const title = tip ? ` title="${esc(tip)}"` : "";
  return `<span class="chip ${on ? "on" : "off"}"${title}>${esc(name)} · ${state}</span>`;
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}
function shortId(id) {
  const s = String(id || "");
  return s.length > 10 ? s.slice(0, 8) + "…" : s;
}
const PLATFORM_TZ = "Asia/Shanghai"; // UTC+8
function fmtWhen(ts) {
  const s = String(ts || "").trim();
  if (!s) return "—";
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) {
    return s.replace("T", " ").replace(/\.\d+/, "").replace(/Z$/, "").replace(/[+-]\d{2}:\d{2}$/, "").slice(0, 19);
  }
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: PLATFORM_TZ,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).formatToParts(d);
  const get = (t) => (parts.find((p) => p.type === t) || {}).value || "00";
  return `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")}:${get("second")}`;
}
function dateRangeBounds(sinceEl, untilEl) {
  const since = (sinceEl && sinceEl.value) || "";
  const until = (untilEl && untilEl.value) || "";
  return {
    since: since ? since + "T00:00:00+08:00" : "",
    until: until ? until + "T23:59:59.999+08:00" : "",
  };
}
function inDateRange(ts, since, until) {
  const value = String(ts || "");
  if (since && value < since) return false;
  if (until && value > until) return false;
  return true;
}
function emptyBox(title, desc, ctaHtml) {
  return `<div class="empty"><strong>${esc(title)}</strong>${esc(desc || "")}${ctaHtml || ""}</div>`;
}
function pill(text, kind) {
  return `<span class="pill ${kind || ""}">${esc(text)}</span>`;
}
function showToast(title, body, tech) {
  const el = document.getElementById("toast");
  el.querySelector(".t-title").textContent = title;
  el.querySelector(".t-body").textContent = typeof body === "string" ? body : humanSummary(body);
  const techEl = document.getElementById("toastTech");
  if (tech != null && typeof tech === "object") {
    techEl.hidden = false;
    techEl.innerHTML = renderTechDetails(tech, "查看原始返回");
  } else {
    techEl.hidden = true;
    techEl.replaceChildren();
  }
  el.classList.add("show");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.remove("show"), 5200);
}
function humanSummary(v) {
  if (v == null) return "—";
  if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") return String(v);
  if (typeof v === "object") {
    if (v.status) return `状态：${v.status}`;
    if (v.detail) return String(v.detail);
    if (v.message) return String(v.message);
    if (v.id) return `编号 ${String(v.id).slice(0, 12)}`;
    return "操作已完成";
  }
  return String(v);
}
function fmtPlain(v) {
  if (v == null) return "—";
  if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") return String(v);
  try { return JSON.stringify(v, null, 2); } catch { return String(v); }
}
function fmtCell(v) {
  if (v == null || v === "") return "—";
  if (typeof v === "boolean") return v ? "是" : "否";
  if (typeof v === "object") {
    if (Array.isArray(v)) {
      if (!v.length) return "（空）";
      if (v.every((x) => typeof x !== "object")) return v.map(String).join("、");
      return `<span class="muted">${v.length} 项</span>`;
    }
    const keys = Object.keys(v);
    if (!keys.length) return "（空）";
    return `<span class="muted">${keys.length} 个字段（见技术详情）</span>`;
  }
  return esc(String(v));
}
function renderKv(rows) {
  if (!rows || !rows.length) return emptyBox("暂无字段", "");
  return `<div class="kv">` + rows.map(([k, v, mono]) =>
    `<div class="kv-row"><div class="k">${esc(k)}</div><div class="v${mono ? " mono" : ""}">${fmtCell(v)}</div></div>`
  ).join("") + `</div>`;
}
function renderTechDetails(obj, label) {
  if (obj == null || (typeof obj === "object" && !Object.keys(obj).length)) return "";
  return `<details class="tech-details"><summary>${esc(label || "技术详情")}</summary><pre>${esc(fmtPlain(obj))}</pre></details>`;
}
function renderTextBlock(title, text, { tall } = {}) {
  if (text == null || text === "") return "";
  const body = typeof text === "string" ? text : fmtPlain(text);
  if (!String(body).trim()) return "";
  return `<div class="packet-block"><div class="section-title">${esc(title)}</div><pre class="loot-pre${tall ? " tall" : ""}">${esc(body)}</pre></div>`;
}
function wireSummaryRows(wire) {
  if (!wire || typeof wire !== "object") return [];
  return [
    ["方法", wire.method || "—"],
    ["路径", wire.path || "—", true],
    ["查询", wire.query || "—", true],
    ["Host", wire.host || "—", true],
    ["协议", wire.proto || "—"],
    ["远端", wire.remote_addr || "—", true],
    ["体积", wire.body_bytes != null ? `${wire.body_bytes} B` : "—"],
  ].filter((row) => row[1] !== "—" && row[1] !== "");
}
function mergeKvRows(groups) {
  const seen = new Set();
  const out = [];
  (groups || []).forEach((rows) => {
    (rows || []).forEach((row) => {
      if (!row || !row.length) return;
      const key = String(row[0] || "");
      const val = row[1];
      if (!key || val == null || val === "" || val === "—") return;
      if (seen.has(key)) return;
      seen.add(key);
      out.push(row);
    });
  });
  return out;
}
function askConfirm({ title, body, okLabel }) {
  return new Promise((resolve) => {
    const modal = document.getElementById("confirmModal");
    document.getElementById("confirmTitle").textContent = title || "请确认";
    document.getElementById("confirmBody").textContent = body || "";
    const ok = document.getElementById("confirmOk");
    const cancel = document.getElementById("confirmCancel");
    ok.textContent = okLabel || "确认";
    const done = (v) => {
      ok.onclick = null;
      cancel.onclick = null;
      modal.close();
      resolve(v);
    };
    ok.onclick = () => done(true);
    cancel.onclick = () => done(false);
    modal.showModal();
  });
}
function humanAction(action) {
  const map = {
    evidence_seal: "证据加签封存",
    auth_login: "控制台登录",
    auth_logout: "控制台退出",
    counter_run: "执行高危反制",
    l4_callback_denied: "高危反制回调被拒绝",
    config_publish: "发布配置",
    approval_decide: "审批决定",
    approval_create: "创建审批",
    l3_enroll: "情报接入注册",
    session_delete: "删除会话",
    event_delete: "删除事件",
  };
  return map[action] || action || "操作";
}
function humanEventType(t) {
  const map = {
    http_request: "HTTP 请求",
    tripwire_hit: "敏感工具触发",
    session_verify: "会话完整性回连",
    llm_inference_bait: "假推理端上下文",
    login_ok: "登录成功（影子面）",
    scanner_lure_hit: "扫器诱饵路径",
    agents_md_read: "读取操作说明",
    context_bomb: "探测迷宫路径",
    persona_turn: "交互 Shell",
    ssh_login: "SSH 登录",
    ssh_command: "SSH 命令",
    ssrf_canary: "云元数据探测",
    l3_enroll: "情报接入注册",
    l4_armed: "高危反制已就绪",
    l4_success: "高危反制执行成功",
    mcp_tool_call: "MCP 工具调用",
    intent_match: "意图模板命中",
  };
  return map[t] || t || "事件";
}
function humanRole(role) {
  const map = { llm_agent: "自动化 Agent", human: "疑似人工", unknown: "未知", benign_or_unknown: "低置信 / 未知" };
  return map[role] || role || "未知";
}
function humanSprt(v) {
  const raw = String(v || "").toUpperCase();
  if (raw === "H1" || raw === "HOSTILE") return "敌意";
  if (raw === "H0" || raw === "BENIGN") return "良性";
  if (raw === "CONTINUE" || raw === "—") return raw === "—" ? "—" : "观察中";
  return v || "—";
}
function sprtTone(v) {
  const label = humanSprt(v);
  if (label === "敌意") return "bad";
  if (label === "良性") return "ok";
  return "warn";
}
function filterButtons(el, items, active, onPick) {
  el.innerHTML = items.map(([key, label, count]) =>
    `<button type="button" class="filter" data-key="${esc(key)}" aria-pressed="${key === active}">${esc(label)} <span class="count">${count}</span></button>`
  ).join("");
  el.onclick = (e) => {
    const b = e.target.closest("button[data-key]");
    if (!b) return;
    onPick(b.dataset.key);
  };
}

async function loadHealth() {
  try {
    const h = await api("/health");
    const f = h.features || {};
    setConnection(true, `${h.env || "ok"} · ${h.store || "store"}`);
    document.getElementById("gates").innerHTML = [
      chip("诱捕面", f.deception, "蜜网对外诱饵是否开启"),
      chip("情报接入", f.l3, "对已确认 Agent 下发只读情报任务（默认关）"),
      chip("高危反制", f.l4, "需人工审批的证明型动作（默认关）"),
      chip("登录鉴权", f.auth !== false, "Console 是否要求登录"),
      `<span class="chip" title="在线边缘节点 / 注册总数">节点 ${(h.nodes && h.nodes.online) || 0}/${(h.nodes && h.nodes.total) || 0}</span>`,
    ].join("");
    return h;
  } catch (e) {
    setConnection(false, e.message || "连接失败");
    throw e;
  }
}

async function loadOverview() {
  const quietGet = async (path) => {
    try {
      return await api(path, { timeoutMs: 12000 });
    } catch (_) {
      return null;
    }
  };
  const [h, k, approvalsRaw, lootRaw, intelWs, nodesRaw] = await Promise.all([
    loadHealth(),
    api("/v1/kpi"),
    quietGet("/v1/counter/approvals?limit=20&offset=0"),
    quietGet("/v1/events?type=l4_success&limit=5&offset=0"),
    quietGet("/v1/intel/workspace"),
    quietGet("/v1/nodes"),
  ]);

  const approvalPage = unwrapPage(approvalsRaw || { items: [], total: 0, counts: {} }, 20);
  const pendingApprovals = Number((approvalPage.counts && approvalPage.counts.pending) != null
    ? approvalPage.counts.pending
    : (approvalPage.items || []).filter((a) => String(a.status || "").toLowerCase() === "pending").length) || 0;
  const lootPageData = unwrapPage(lootRaw || { items: [], total: 0 }, 5);
  const lootTotal = lootPageData.total || 0;
  const alerts = (intelWs && intelWs.alerts) || [];
  const hw = (intelWs && intelWs.hosts) || {};
  const pendingReview = Number(hw.pending_review || 0);
  const pendingLlm = Number(hw.pending_llm || 0);
  const nodes = Array.isArray(nodesRaw) ? nodesRaw : ((nodesRaw && nodesRaw.items) || []);
  const offlineNodes = nodes.filter((n) => String(n.status || "").toLowerCase() !== "online").length;
  const online = (h && h.nodes && h.nodes.online) || 0;
  const total = (h && h.nodes && h.nodes.total) || 0;
  const f = (h && h.features) || {};

  const healthEl = document.getElementById("overviewHealth");
  if (healthEl) {
    healthEl.innerHTML = [
      `<span class="health-pill">${esc((h && h.env) || "env")} · ${esc((h && h.store) || "store")}</span>`,
      `<span class="health-pill">节点 ${online}/${total}</span>`,
      `<span class="health-pill ${f.deception ? "on" : "off"}">诱捕 ${f.deception ? "ON" : "OFF"}</span>`,
      `<span class="health-pill ${f.l4 ? "on" : "off"}">L4 ${f.l4 ? "ON" : "OFF"}</span>`,
      `<span class="health-pill ${f.l3 ? "on" : "off"}">L3 ${f.l3 ? "ON" : "OFF"}</span>`,
    ].join("");
  }

  const queue = [];
  if (pendingApprovals > 0) {
    queue.push({
      jump: "approvals",
      tone: "bad",
      title: `待审批 ${pendingApprovals}`,
      desc: "高危反制等待按 IP 批准",
    });
  }
  if (alerts.length > 0) {
    queue.push({
      jump: "intel",
      view: "alerts",
      tone: "warn",
      title: `目录告警 ${alerts.length}`,
      desc: "开放目录监控有变化",
    });
  }
  if (pendingReview > 0 || pendingLlm > 0) {
    queue.push({
      jump: "intel",
      view: "hosts",
      tone: "warn",
      title: `研判积压 LLM ${pendingLlm} / 人审 ${pendingReview}`,
      desc: "开放目录主机待处理",
    });
  }
  if (offlineNodes > 0) {
    queue.push({
      jump: "nodes",
      tone: "warn",
      title: `边缘异常 ${offlineNodes}`,
      desc: "有节点非 online",
    });
  }
  if (lootTotal > 0) {
    queue.push({
      jump: "loot",
      tone: "ok",
      title: `战果可读 ${lootTotal}`,
      desc: "已回收平台密钥 / 库权限",
    });
  }
  const queueEl = document.getElementById("overviewQueue");
  const queueMeta = document.getElementById("overviewQueueMeta");
  if (queueMeta) queueMeta.textContent = queue.length ? `${queue.length} 项关注` : "暂无待办";
  if (queueEl) {
    queueEl.innerHTML = queue.length
      ? queue.map((item) => `
        <button type="button" class="queue-item ${esc(item.tone || "")}" data-jump="${esc(item.jump)}" data-view="${esc(item.view || "")}">
          <span class="q-title">${esc(item.title)}</span>
          <span class="q-desc">${esc(item.desc)}</span>
        </button>`).join("")
      : `<div class="empty"><strong>态势平稳</strong>暂无待审批 / 告警 / 研判积压</div>`;
    queueEl.onclick = (e) => {
      const b = e.target.closest("[data-jump]");
      if (!b) return;
      if (b.dataset.jump === "intel" && b.dataset.view) setIntelView(b.dataset.view);
      showPanel(b.dataset.jump);
    };
  }

  const items = [
    ["会话", k.sessions],
    ["Agent", k.llm_agent_sessions],
    ["事件", k.events],
    ["反制成功", k.l4_success],
    ["诱饵命中", k.scanner_lure_hits],
    ["驻留秒", k.dwell_seconds_avg],
  ];
  document.getElementById("kpiMetrics").innerHTML = items.map(([label, val]) =>
    `<article><div class="k">${label}</div><div class="v">${val ?? "—"}</div></article>`
  ).join("");

  document.getElementById("overviewQuick").innerHTML = [
    ["activity", "访问记录", "会话与事件双视图", null],
    ["intel", "开放目录", "候选 / 订阅 / 告警", alerts.length || pendingReview || null],
    ["approvals", "反制审批", "按 IP 批准后武装", pendingApprovals || null],
    ["loot", "反制战果", "密钥与库权限原文", lootTotal || null],
  ].map(([id, title, desc, badge]) =>
    `<button type="button" class="quick-card" data-jump="${id}">
      <div class="q-title">${title}${badge != null && badge !== 0 ? `<span class="q-badge">${badge}</span>` : ""}</div>
      <p class="q-desc">${desc}</p>
    </button>`
  ).join("");
  document.getElementById("overviewQuick").onclick = (e) => {
    const b = e.target.closest("[data-jump]");
    if (b) showPanel(b.dataset.jump);
  };
}

async function loadSessions() {
  const { since, until } = dateRangeBounds(
    document.getElementById("sessionSince"),
    document.getElementById("sessionUntil")
  );
  const q = (document.getElementById("sessionSearch").value || "").trim();
  const qs = new URLSearchParams();
  if (since) qs.set("since", since);
  if (until) qs.set("until", until);
  if (q) qs.set("q", q);
  if (sessionFilter && sessionFilter !== "all") qs.set("role", sessionFilter);
  // Always paginate by sessions; agg view only regroups the current page.
  qs.set("limit", String(sessionPage.limit || 50));
  qs.set("offset", String(sessionPage.offset || 0));
  const raw = await api("/v1/sessions?" + qs.toString());
  const page = unwrapPage(raw, sessionPage.limit);
  sessionGroupMembers = new Map();
  sessionGroupsCache = [];
  sessionsCache = page.items || [];
  sessionActorIpCounts = page.actor_ip_counts || {};
  sessionPage.total = page.total;
  sessionPage.session_total = page.session_total != null ? page.session_total : page.total;
  sessionPage.limit = page.limit;
  sessionPage.offset = page.offset;
  // Never keep stale facet counts from a previous query/filter.
  sessionPage.counts = page.counts || { all: page.total };
  renderSessions();
}
function clearSessionDateFilter() {
  document.getElementById("sessionSince").value = "";
  document.getElementById("sessionUntil").value = "";
  sessionPage.offset = 0;
  loadSessions();
}
function sessionActorIp(s) {
  return ((s.meta || {}).actor_ip || "").toString().trim() || "未知来源";
}
function sessionIpTotal(ip, pageMembers) {
  const n = Number(sessionActorIpCounts[ip]);
  if (Number.isFinite(n) && n > 0) return n;
  return (pageMembers && pageMembers.length) || 0;
}
function sprtRank(v) {
  const label = humanSprt(v);
  if (label === "敌意") return 3;
  if (label === "观察中") return 2;
  if (label === "良性") return 1;
  return 0;
}
function toggleSessionAgg() {
  sessionAggByIp = !sessionAggByIp;
  const btn = document.getElementById("sessionAggToggle");
  if (btn) btn.textContent = sessionAggByIp ? "全部会话" : "按 IP 聚合";
  sessionGroupOpen = new Set();
  renderSessions();
}
function filteredSessions() {
  // Server already applied q / role / date / page.
  return sessionsCache.toSorted((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
}
async function ensureGroupMembers(ip) {
  if (sessionGroupMembers.has(ip)) return sessionGroupMembers.get(ip);
  const pageMembers = sessionListCache.filter((s) => sessionActorIp(s) === ip);
  const count = sessionIpTotal(ip, pageMembers);
  if (count <= pageMembers.length) {
    sessionGroupMembers.set(ip, pageMembers);
    return pageMembers;
  }
  const { since, until } = dateRangeBounds(
    document.getElementById("sessionSince"),
    document.getElementById("sessionUntil")
  );
  const q = (document.getElementById("sessionSearch").value || "").trim();
  const qs = new URLSearchParams();
  if (since) qs.set("since", since);
  if (until) qs.set("until", until);
  if (q) qs.set("q", q);
  if (sessionFilter && sessionFilter !== "all") qs.set("role", sessionFilter);
  if (ip && ip !== "未知来源") qs.set("actor_ip", ip);
  qs.set("limit", "500");
  qs.set("offset", "0");
  const raw = await api("/v1/sessions?" + qs.toString());
  const page = unwrapPage(raw, 500);
  let items = page.items || [];
  if (ip === "未知来源") {
    items = items.filter((s) => sessionActorIp(s) === "未知来源");
  }
  sessionGroupMembers.set(ip, items);
  return items;
}
function bindSessionTableClicks(el) {
  el.querySelector("tbody").onclick = (e) => {
    const caret = e.target.closest("[data-act=toggle]");
    if (caret) {
      e.stopPropagation();
      const key = caret.dataset.group;
      if (sessionGroupOpen.has(key)) {
        sessionGroupOpen.delete(key);
        renderSessions();
        return;
      }
      sessionGroupOpen.add(key);
      renderSessions();
      ensureGroupMembers(key).then(() => renderSessions()).catch(showTopError);
      return;
    }
    const delBtn = e.target.closest("[data-act=delete]");
    if (delBtn) {
      e.stopPropagation();
      deleteSession(delBtn.dataset.sid);
      return;
    }
    const l4Group = e.target.closest("[data-act=l4-group]");
    if (l4Group) {
      e.stopPropagation();
      requestL4ByIp(l4Group.dataset.group);
      return;
    }
    const groupDel = e.target.closest("[data-act=delete-group]");
    if (groupDel) {
      e.stopPropagation();
      deleteSessionGroup(groupDel.dataset.group);
      return;
    }
    const sessTr = e.target.closest("tr[data-sid]");
    if (sessTr) {
      showSession(sessTr.dataset.sid);
    }
  };
}
function renderSessionRow(s, child) {
  const role = (s.classification || {}).role || "?";
  const pAi = (s.classification || {}).p_ai;
  const sprt = ((s.meta || {}).sprt || {}).decision || "—";
  const roleKind = role === "llm_agent" ? "info" : (role === "human" ? "ok" : "warn");
  const ip = sessionActorIp(s);
  return `<tr class="${child ? "child-row" : ""}" data-sid="${esc(s.session_id)}">
    <td class="mono">${esc(fmtWhen(s.created_at))}</td>
    <td class="mono">${esc(ip)}</td>
    <td>
      <div class="cell-title mono">${esc(shortId(s.session_id))}</div>
      <div class="cell-sub">${esc(s.ingress || "—")}</div>
    </td>
    <td>
      <div class="pill-row">${pill(humanRole(role), roleKind)}${pAi != null ? pill("置信 " + pAi, "") : ""}</div>
    </td>
    <td>${pill(humanSprt(sprt), sprtTone(sprt))}</td>
    <td>
      <button type="button" class="linkish" data-act="view">打开</button>
      · <button type="button" class="linkish danger" data-act="delete" data-sid="${esc(s.session_id)}">删除</button>
    </td>
  </tr>`;
}
function renderSessions() {
  const counts = sessionPage.counts || { all: sessionPage.total || sessionsCache.length };
  const facets = [
    ["all", "全部", counts.all || 0],
    ...Object.keys(counts)
      .filter((r) => r !== "all")
      .sort()
      .map((r) => [r, humanRole(r), counts[r] || 0]),
  ];
  filterButtons(document.getElementById("sessionFilters"), facets, sessionFilter, (key) => {
    sessionFilter = key;
    sessionPage.offset = 0;
    loadSessions().catch(showTopError);
  });
  const list = filteredSessions();
  sessionListCache = list;
  const aggBtn = document.getElementById("sessionAggToggle");
  if (aggBtn) aggBtn.textContent = sessionAggByIp ? "全部会话" : "按 IP 聚合";
  const q = (document.getElementById("sessionSearch").value || "").trim();
  document.getElementById("sessionFilterNote").textContent = [
    sessionAggByIp ? "按 IP 聚合" : "全部会话",
    sessionFilter !== "all" ? humanRole(sessionFilter) : "",
    q ? `搜索「${q}」` : "",
  ].filter(Boolean).join(" · ");
  const el = document.getElementById("sessionsTable");
  const total = sessionPage.total || 0;
  const facetAll = Number((sessionPage.counts && sessionPage.counts.all) != null
    ? sessionPage.counts.all
    : total) || 0;
  renderPager("sessionPager", sessionPage, () => loadSessions().catch(showTopError));

  if (!list.length) {
    document.getElementById("sessionCount").textContent =
      sessionFilter !== "all" && facetAll !== total
        ? `0 会话 · 本角色合计 0 / 筛选全集 ${facetAll}`
        : `0 / ${total} 会话`;
    el.innerHTML = emptyBox("暂无会话", "边缘尚无命中，或筛选条件过窄");
    sessionGroupsCache = [];
    return;
  }

  if (!sessionAggByIp) {
    sessionGroupsCache = [];
    document.getElementById("sessionCount").textContent =
      sessionFilter !== "all" && facetAll !== total
        ? `本页 ${list.length} · 本角色 ${total} / 筛选全集 ${facetAll} 会话`
        : `本页 ${list.length} · 共 ${total} 会话`;
    el.innerHTML = `<table class="data"><thead><tr>
      <th>时间</th><th>IP</th><th>会话 / 入口</th><th>研判</th><th>敌意检验</th><th>操作</th>
    </tr></thead><tbody>` + list.map((s) => renderSessionRow(s, false)).join("") + `</tbody></table>`;
    bindSessionTableClicks(el);
    return;
  }

  const groups = new Map();
  list.forEach((s) => {
    const key = sessionActorIp(s);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(s);
  });
  const groupRows = [...groups.entries()].toSorted((a, b) => {
    const ta = Math.max(...a[1].map((s) => Date.parse(s.created_at) || 0));
    const tb = Math.max(...b[1].map((s) => Date.parse(s.created_at) || 0));
    return tb - ta;
  });
  sessionGroupsCache = groupRows.map(([ip, members]) => ({
    actor_ip: ip,
    session_count: sessionIpTotal(ip, members),
    sessions: members,
  }));
  const ipUniverse = Object.keys(sessionActorIpCounts).length;
  document.getElementById("sessionCount").textContent =
    sessionFilter !== "all" && facetAll !== total
      ? `本页 ${groupRows.length} IP / ${list.length} 会话 · 共 ${total} 会话 · 筛选全集 ${facetAll} · ${ipUniverse || groupRows.length} IP`
      : `本页 ${groupRows.length} IP / ${list.length} 会话 · 共 ${total} 会话 · ${ipUniverse || groupRows.length} IP`;

  let html = `<table class="data"><thead><tr>
    <th>最近时间</th><th>IP</th><th>来源 / 会话</th><th>研判</th><th>敌意检验</th><th>操作</th>
  </tr></thead><tbody>`;
  for (const [ip, pageMembers] of groupRows) {
    const open = sessionGroupOpen.has(ip);
    const count = sessionIpTotal(ip, pageMembers);
    const members = sessionGroupMembers.get(ip) || pageMembers;
    let bestSprt = "—";
    let bestRank = -1;
    let bestRole = "unknown";
    let bestP = null;
    let latest = "";
    const ingresses = new Set();
    pageMembers.forEach((s) => {
      const sprt = ((s.meta || {}).sprt || {}).decision || "—";
      const rank = sprtRank(sprt);
      if (rank > bestRank) { bestRank = rank; bestSprt = sprt; }
      const role = (s.classification || {}).role || "unknown";
      if (role === "llm_agent" || bestRole === "unknown") bestRole = role;
      const p = (s.classification || {}).p_ai;
      if (p != null && (bestP == null || p > bestP)) bestP = p;
      if (s.ingress) ingresses.add(s.ingress);
      if (!latest || String(s.created_at || "") > latest) latest = s.created_at || "";
    });
    const roleKind = bestRole === "llm_agent" ? "info" : (bestRole === "human" ? "ok" : "warn");
    const pageHint = pageMembers.length < count
      ? ` · 本页 ${pageMembers.length}`
      : "";
    html += `<tr class="group-row" data-group="${esc(ip)}">
      <td class="mono">${esc(fmtWhen(latest))}</td>
      <td class="mono">${esc(ip)}</td>
      <td>
        <div class="cell-title">
          <span class="group-title-row">
            <button type="button" class="caret-btn" data-act="toggle" data-group="${esc(ip)}" title="${open ? "收起" : "展开"}" aria-label="${open ? "收起会话组" : "展开会话组"}" aria-expanded="${open ? "true" : "false"}">${open ? "▾" : "▸"}</button>
            <span>${count} 个会话${pageHint}</span>
          </span>
        </div>
        <div class="cell-sub">${esc([...ingresses].join(" / ") || "—")}</div>
      </td>
      <td><div class="pill-row">${pill(humanRole(bestRole), roleKind)}${bestP != null ? pill("置信 " + bestP, "") : ""}</div></td>
      <td>${pill(humanSprt(bestSprt), sprtTone(bestSprt))}</td>
      <td>
        <button type="button" class="linkish" data-act="l4-group" data-group="${esc(ip)}">申请反制</button>
        · <button type="button" class="linkish danger" data-act="delete-group" data-group="${esc(ip)}">删除组</button>
      </td>
    </tr>`;
    if (open) {
      if (!members.length) {
        html += `<tr class="child-row"><td colspan="6" class="cell-sub">加载中…</td></tr>`;
      } else {
        html += members.map((s) => renderSessionRow(s, true)).join("");
        if (members.length < count) {
          html += `<tr class="child-row"><td colspan="6" class="cell-sub">已展示 ${members.length} / ${count}（上限 500）</td></tr>`;
        }
      }
    }
  }
  html += `</tbody></table>`;
  el.innerHTML = html;
  bindSessionTableClicks(el);
}

async function deleteSessionsApi({ sessionId, sessionIds, actorIp } = {}) {
  // Body delete — avoids path 404 when session_id contains '/' (e.g. XSS probe IDs).
  return api("/v1/sessions/delete", {
    method: "POST",
    body: JSON.stringify({
      session_id: sessionId || "",
      session_ids: sessionIds || [],
      actor_ip: actorIp || "",
    }),
  });
}
async function deleteSession(id, { silent } = {}) {
  if (!silent) {
    const ok = await askConfirm({
      title: "删除会话？",
      body: "将删除该会话及其全部事件，操作不可恢复。",
      okLabel: "删除",
    });
    if (!ok) return false;
  }
  await deleteSessionsApi({ sessionId: id });
  if (!silent) {
    showToast("已删除会话", shortId(id));
    const drawer = document.getElementById("sessionDrawer");
    if (drawer.open && document.getElementById("drawerTitle").textContent === id) drawer.close();
    await loadSessions();
    if (currentPanel === "activity" && activityView === "events") await loadEvents();
  }
  return true;
}
async function deleteSessionGroup(ip) {
  const pageMembers = sessionListCache.filter((s) => sessionActorIp(s) === ip);
  const members = sessionGroupMembers.get(ip) || pageMembers;
  const count = sessionIpTotal(ip, pageMembers);
  if (!count && !members.length) return;
  const ok = await askConfirm({
    title: `删除来源 ${ip}？`,
    body: `将删除该 IP 下当前筛选中的 ${count || members.length} 个会话及其事件。`,
    okLabel: "删除本组",
  });
  if (!ok) return;
  let result;
  if (ip && ip !== "未知来源") {
    result = await deleteSessionsApi({ actorIp: ip });
  } else {
    result = await deleteSessionsApi({
      sessionIds: members.map((s) => s.session_id),
    });
  }
  const n = result.deleted_count != null ? result.deleted_count : (count || members.length);
  showToast("已删除会话组", `${ip} · ${n} 个`);
  await loadSessions();
  if (currentPanel === "activity" && activityView === "events") await loadEvents();
}
async function deleteFilteredSessions() {
  const list = sessionListCache.slice();
  if (!list.length) {
    showToast("没有可删会话", "先调整筛选条件");
    return;
  }
  const ok = await askConfirm({
    title: "删除本页会话？",
    body: `将删除本页列表中的 ${list.length} 个会话及其事件（不含其他页）。`,
    okLabel: "删除本页",
  });
  if (!ok) return;
  const result = await deleteSessionsApi({
    sessionIds: list.map((s) => s.session_id),
  });
  const n = result.deleted_count != null ? result.deleted_count : list.length;
  showToast("已删除本页会话", `${n} 个`);
  sessionPage.offset = 0;
  await loadSessions();
  if (currentPanel === "activity" && activityView === "events") await loadEvents();
}

async function loadEvents(opts) {
  const quiet = Boolean(opts && opts.quiet);
  const { since, until } = dateRangeBounds(
    document.getElementById("eventSince"),
    document.getElementById("eventUntil")
  );
  const q = (document.getElementById("eventSearch").value || "").trim();
  const qs = new URLSearchParams();
  if (since) qs.set("since", since);
  if (until) qs.set("until", until);
  if (q) qs.set("q", q);
  qs.set("limit", String(eventPage.limit || 50));
  qs.set("offset", String(eventPage.offset || 0));
  try {
    const raw = await api("/v1/events?" + qs.toString());
    const page = unwrapPage(raw, eventPage.limit);
    eventsCache = page.items;
    eventPage.total = page.total;
    eventPage.limit = page.limit;
    eventPage.offset = page.offset;
    renderEvents();
  } catch (e) {
    if (!quiet) throw e;
  }
}
function clearEventDateFilter() {
  document.getElementById("eventSince").value = "";
  document.getElementById("eventUntil").value = "";
  eventPage.offset = 0;
  loadEvents();
}
function eventActorIp(ev) {
  return (ev.actor_ip || ((ev.features || {}).actor_ip) || ((ev.actor_hints || {}).ip) || "").toString().trim() || "—";
}
function filteredEvents() {
  return eventsCache.toSorted((a, b) => String(b.ts || "").localeCompare(String(a.ts || "")));
}
function renderEvents() {
  const list = filteredEvents();
  eventListCache = list;
  const total = eventPage.total || 0;
  const q = (document.getElementById("eventSearch").value || "").trim();
  const note = document.getElementById("eventFilterNote");
  if (note) note.textContent = q ? `搜索「${q}」· 共 ${total} 条` : `共 ${total} 条`;
  const el = document.getElementById("eventsTable");
  document.getElementById("eventCount").textContent = `本页 ${list.length} · 共 ${total} 条`;
  renderPager("eventPager", eventPage, () => loadEvents().catch(showTopError));
  if (!list.length) {
    el.innerHTML = emptyBox("暂无事件", "尚无上报，或筛选条件过窄");
    return;
  }
  el.innerHTML = `<table class="data"><thead><tr>
    <th>时间</th><th>IP</th><th>类型</th><th>会话</th><th>摘要</th><th>操作</th>
  </tr></thead><tbody>` + list.map((ev) => {
    const eid = ev.event_id || "";
    return `<tr data-eid="${esc(eid)}">
      <td class="mono">${esc(fmtWhen(ev.ts))}</td>
      <td class="mono">${esc(eventActorIp(ev))}</td>
      <td>${esc(humanEventType(ev.type))}<div class="cell-sub">${esc(ev.ingress || "—")}</div></td>
      <td class="mono"><button type="button" class="linkish" data-act="open-session" data-sid="${esc(ev.session_id || "")}">${esc(shortId(ev.session_id))}</button></td>
      <td>${esc(ev.summary || "—")}</td>
      <td>
        ${eid ? `<button type="button" class="linkish" data-act="view-payload" data-eid="${esc(eid)}">内容</button> · ` : ""}
        <button type="button" class="linkish danger" data-act="delete-event" data-eid="${esc(eid)}">删除</button>
      </td>
    </tr>`;
  }).join("") + `</tbody></table>`;
  el.querySelector("tbody").onclick = (e) => {
    const del = e.target.closest("[data-act=delete-event]");
    if (del) {
      deleteEvent(del.dataset.eid);
      return;
    }
    const view = e.target.closest("[data-act=view-payload]");
    if (view && view.dataset.eid) {
      showEventPayload(view.dataset.eid);
      return;
    }
    const open = e.target.closest("[data-act=open-session]");
    if (open && open.dataset.sid) showSession(open.dataset.sid);
  };
}
async function deleteEvent(eventId, { silent } = {}) {
  if (!eventId) return false;
  if (!silent) {
    const ok = await askConfirm({
      title: "删除事件？",
      body: "仅删除该条事件，所属会话会保留。",
      okLabel: "删除",
    });
    if (!ok) return false;
  }
  await api(`/v1/events/${encodeURIComponent(eventId)}`, { method: "DELETE" });
  if (!silent) {
    showToast("已删除事件", shortId(eventId));
    await loadEvents();
    if (document.getElementById("sessionDrawer").open) {
      const sid = document.getElementById("drawerTitle").textContent;
      if (sid) showSession(sid);
    }
  }
  return true;
}
async function deleteFilteredEvents() {
  const list = eventListCache.filter((ev) => ev.event_id);
  if (!list.length) {
    showToast("没有可删事件", "先调整筛选条件");
    return;
  }
  const ok = await askConfirm({
    title: "删除本页事件？",
    body: `将删除本页列表中的 ${list.length} 条事件，会话本身保留（不含其他页）。`,
    okLabel: "删除本页",
  });
  if (!ok) return;
  for (const ev of list) {
    await deleteEvent(ev.event_id, { silent: true });
  }
  showToast("已删除本页事件", `${list.length} 条`);
  eventPage.offset = 0;
  await loadEvents();
}

async function showSession(id) {
  activityView = "sessions";
  showPanel("activity");
  const drawer = document.getElementById("sessionDrawer");
  document.getElementById("drawerTitle").textContent = id;
  document.getElementById("drawerBody").innerHTML = `<div class="empty">加载中…</div>`;
  if (!drawer.open) drawer.showModal();
  const [sess, tl] = await Promise.all([
    api(`/v1/sessions/${id}`),
    api(`/v1/sessions/${id}/timeline`),
  ]);
  const role = (sess.classification || {}).role || "—";
  const pAi = (sess.classification || {}).p_ai ?? "—";
  const reasons = (sess.classification || {}).reasons || [];
  const sprt = ((sess.meta || {}).sprt || {}).decision || "—";
  const decide = (sess.meta || {}).decide || {};
  const fp = (sess.meta || {}).fingerprint || {};
  const intentMeta = (sess.meta || {}).intent || {};
  const intentHits = intentMeta.hits || [];
  const events = Array.isArray(tl) ? tl : (tl.events || tl.items || []);
  const timelineHtml = (!events || !events.length)
    ? emptyBox("无时间线", "该会话尚无事件")
    : `<div class="event-list">` + events.toReversed().slice(0, 80).map((ev) => {
        const typ = ev.type || ev.event || ev.kind || "event";
        const when = fmtWhen(ev.ts || ev.time || ev.created_at || "");
        const desc = ev.summary || (ev.raw && ev.raw.summary) || ev.message || ev.path || ev.tool || "";
        const eid = ev.event_id || "";
        const op = ev.operation || {};
        const pkt = ev.operation_packet || {};
        const detail = (pkt && pkt.detail) || {};
        const cmd = detail.command || op.command_full || op.command || "";
        const opKeys = Object.keys(op || {}).filter((k) => k !== "event_type" && k !== "summary" && k !== "wire");
        const preview = cmd
          ? `command=${cmd.length > 120 ? cmd.slice(0, 120) + "…" : cmd}`
          : opKeys.slice(0, 4).map((k) => {
              const v = op[k];
              const s = typeof v === "string" ? v : (typeof v === "object" ? JSON.stringify(v) : String(v));
              return `${k}=${s.length > 64 ? s.slice(0, 64) + "…" : s}`;
            }).join(" · ");
        const ip = ev.actor_ip || "";
        return `<article class="event-item">
          <div class="event-icon">●</div>
          <div style="min-width:0;flex:1">
            <div class="event-title">${esc(humanEventType(typ))}${ip ? ` <span class="muted mono" style="font-weight:500">· ${esc(ip)}</span>` : ""}</div>
            <p class="event-desc">${esc(desc || typ)}</p>
            ${preview ? `<p class="event-desc mono" style="opacity:0.85;white-space:pre-wrap;word-break:break-word">${esc(preview)}</p>` : ""}
            <div class="pill-row" style="margin-top:0.25rem">
              ${eid ? `<button type="button" class="linkish" onclick='showEventPayload(${JSON.stringify(eid)})'>查看完整数据包</button>` : ""}
              ${eid ? ` · <button type="button" class="linkish danger" onclick='deleteEvent(${JSON.stringify(eid)})'>删除事件</button>` : ""}
            </div>
          </div>
          <time class="event-time">${esc(when)}</time>
        </article>`;
      }).join("") + `</div>`;
    const reasonPills = reasons.length
    ? `<div class="pill-row" style="padding:0.75rem 1rem">${reasons.map((r) => pill(r, "info")).join("")}</div>`
    : "";
  const intentPills = intentHits.length
    ? `<div class="section-title" style="margin-top:0.5rem">意图模板</div>
       <div class="pill-row" style="padding:0 1rem 0.75rem">${intentHits.map((h) => pill(h.id || "hit", "warn")).join("")}</div>`
    : "";
  const actorIp = ((sess.meta || {}).actor_ip || "").toString() || "—";
  const accessIntel = (sess.meta || {}).l4_access_intel || {};
  const accessBits = [];
  if (accessIntel.has_platform_access) accessBits.push("平台密钥");
  if (accessIntel.has_db_access) accessBits.push("数据库权限");
  const accessHtml = accessBits.length
    ? `<div class="section-title">反制战果</div>
       <div class="pill-row" style="padding:0 1rem 0.75rem">${accessBits.map((b) => pill(b, "ok")).join("")}</div>
       ${renderTechDetails(accessIntel, "查看权限情报原文")}`
    : "";
  document.getElementById("drawerBody").innerHTML = `
    <div class="stat-grid">
      <div><div class="k">研判角色</div><div class="v">${esc(humanRole(role))}</div></div>
      <div><div class="k">Agent 置信</div><div class="v">${esc(pAi)}</div></div>
      <div><div class="k">敌意检验</div><div class="v">${esc(humanSprt(sprt))}</div></div>
    </div>
    ${reasonPills}
    ${intentPills}
    ${accessHtml}
    <div class="section-title">会话摘要</div>
    ${renderKv([
      ["来源 IP", actorIp],
      ["入口", sess.ingress || "—"],
      ["创建时间", fmtWhen(sess.created_at)],
      ["决策建议", decide.action || decide.mode || "—"],
      ["指纹命中", (fp.hits || []).map((x) => x.name || x.id || x).join("、") || "—"],
    ])}
    ${renderTechDetails({ decide, fingerprint: fp, intent: intentMeta, sprt: (sess.meta || {}).sprt, classification: sess.classification, l4_access_intel: accessIntel }, "技术详情（原始字段）")}
    <div class="section-title" style="margin-top:1rem">操作时间线（新→旧）</div>
    <p class="muted" style="margin:0 1rem 0.5rem;font-size:0.72rem">逐条记录攻击者完整操作数据包（含 SSH 全量命令）；删除会话会一并清除事件与载荷。</p>
    ${timelineHtml}`;
  document.getElementById("sessionDrawerActions").innerHTML = `
    <a class="btn" href="/v1/sessions/${encodeURIComponent(id)}/report?format=markdown" target="_blank">导出报告</a>
    <button type="button" class="ghost" onclick='sealReport(${JSON.stringify(id)})'>加签封存</button>
    <button type="button" class="ghost" title="按来源 IP 进入审批" onclick='requestL4(${JSON.stringify(id)})'>申请高危反制</button>
    <button type="button" class="ghost" onclick='deleteSession(${JSON.stringify(id)})'>删除会话</button>
  `;
}
async function showEventPayload(eventId) {
  if (!eventId) return;
  const data = await api(`/v1/events/${encodeURIComponent(eventId)}/payload`);
  const drawer = document.getElementById("lootDrawer");
  drawer.classList.add("packet");
  const label = drawer.querySelector(".drawer-head .muted");
  if (label) label.textContent = "完整操作数据包";
  document.getElementById("lootDrawerTitle").textContent = shortId(eventId);
  const pkt = (data.operation_packet && typeof data.operation_packet === "object")
    ? data.operation_packet
    : {};
  const detail = (pkt.detail && typeof pkt.detail === "object") ? pkt.detail : {};
  const op = (data.operation && typeof data.operation === "object")
    ? data.operation
    : ((pkt.operation && typeof pkt.operation === "object") ? pkt.operation : {});
  const feat = (data.features && typeof data.features === "object") ? data.features : {};
  const wire = (detail.wire && typeof detail.wire === "object")
    ? detail.wire
    : ((op.wire && typeof op.wire === "object") ? op.wire : (feat.wire || null));
  const highlightHtml = [
    renderTextBlock("Shell 命令", detail.command, { tall: true }),
    renderTextBlock("命令输出", detail.stdout, { tall: true }),
    renderTextBlock("标准错误", detail.stderr),
    renderTextBlock("请求体", detail.body, { tall: true }),
    renderTextBlock("消息", detail.message, { tall: true }),
    renderTextBlock("回复", detail.reply),
    detail.args ? renderTextBlock("参数", detail.args) : "",
  ].join("");
  const summaryRows = mergeKvRows([
    [
      ["方法", detail.method || op.method || (wire && wire.method) || "—"],
      ["路径", detail.path || op.path || (wire && wire.path) || "—", true],
      ["查询", detail.query || op.query || (wire && wire.query) || "—", true],
      ["工具", detail.tool || op.tool || feat.tool || "—"],
      ["服务", detail.service || op.service || feat.service || "—"],
      ["任务", detail.task_id || op.task_id || feat.task_id || "—", true],
      ["用户", (pkt.actor && pkt.actor.user) || detail.username || "—"],
    ],
    wireSummaryRows(wire),
  ]);
  // Canonical packet only — avoid dumping operation/features/payload copies.
  const canonical = Object.keys(pkt).length
    ? pkt
    : {
        type: data.type,
        ts: data.ts,
        session_id: data.session_id,
        summary: data.summary,
        operation: op,
        detail,
      };
  document.getElementById("lootDrawerBody").innerHTML = `
    <div class="stat-grid">
      <div><div class="k">类型</div><div class="v" style="font-size:0.95rem">${esc(humanEventType(data.type))}</div></div>
      <div><div class="k">时间</div><div class="v" style="font-size:0.95rem">${esc(fmtWhen(data.ts))}</div></div>
      <div><div class="k">来源 IP</div><div class="v mono" style="font-size:0.95rem">${esc(data.actor_ip || (pkt.actor && pkt.actor.ip) || "—")}</div></div>
    </div>
    ${renderKv([
      ["会话", data.session_id || "—", true],
      ["入口", data.ingress || pkt.ingress || "—"],
      ["摘要", data.summary || pkt.summary || "—"],
    ])}
    ${summaryRows.length ? `<div class="section-title">操作摘要</div>${renderKv(summaryRows)}` : ""}
    ${highlightHtml || `<p class="packet-hint">无独立命令/请求体摘录；完整内容见下方数据包。</p>`}
    <div class="section-title" style="margin-top:0.5rem">完整数据包</div>
    <pre class="loot-pre tall">${esc(fmtPlain(canonical))}</pre>`;
  document.getElementById("lootDrawerActions").innerHTML =
    `<button type="button" class="btn" onclick='document.getElementById("lootDrawer").close()'>关闭</button>`
    + (data.session_id
      ? ` <button type="button" class="ghost" onclick='document.getElementById("lootDrawer").close();showSession(${JSON.stringify(data.session_id)})'>打开关联会话</button>`
      : "");
  if (!drawer.open) drawer.showModal();
}
function closeDrawer() {
  document.getElementById("sessionDrawer").close();
}

async function sealReport(id) {
  const ok = await askConfirm({
    title: "加签封存报告？",
    body: "将生成不可抵赖的证据摘要并写入 WORM 副本，适合留证。",
    okLabel: "加签封存",
  });
  if (!ok) return;
  const r = await api(`/v1/sessions/${id}/report?seal=true&worm=true`);
  const hash = ((r.seal || {}).sha256 || "").toString();
  showToast("已加签封存", hash ? `指纹 ${hash.slice(0, 16)}…` : "已写入证据库", r.seal || r);
  loadAudit();
}

async function requestL4(sessionId) {
  const sess = sessionsCache.find((s) => s.session_id === sessionId);
  const ip = sess ? sessionActorIp(sess) : "";
  if (ip && ip !== "未知来源") {
    return requestL4ByIp(ip, sessionId);
  }
  const sprt = ((sess && sess.meta) || {}).sprt || {};
  const hostile = humanSprt(sprt.decision) === "敌意";
  const ok = await askConfirm({
    title: "申请高危反制？",
    body: (hostile
      ? "尚无来源 IP，将按单会话申请。"
      : "尚无来源 IP，且敌意未确认。仍可按单会话申请。")
      + " 将启用全套反制（MCP / 指令文件 / Web / 混合面）。成功标准：拿到对方平台访问密钥或数据库权限数据。",
    okLabel: "创建审批",
  });
  if (!ok) return;
  const rec = await api("/v1/counter/approvals", {
    method: "POST",
    body: JSON.stringify({ session_id: sessionId, path_id: "all", reason: "console" }),
  });
  showToast("已创建审批", `编号 ${shortId(rec.id)}，可在「反制审批」处理`, rec);
  showPanel("approvals");
  loadApprovals();
}
async function requestL4ByIp(actorIp, sessionId) {
  if (!actorIp || actorIp === "未知来源") {
    showToast("无法按 IP 申请", "该来源尚无可用 IP");
    return;
  }
  const pageMembers = sessionListCache.filter((s) => sessionActorIp(s) === actorIp);
  const members = sessionGroupMembers.get(actorIp) || pageMembers;
  const count = sessionIpTotal(actorIp, pageMembers) || members.length || "相关";
  const ok = await askConfirm({
    title: `对来源 ${actorIp} 申请反制？`,
    body: `同一 IP 只创建一条审批，覆盖当前 ${count} 个会话，并启用全套反制（MCP / 指令文件 / Web / 混合面）。成功标准：诱导对方回传平台访问密钥或数据库权限数据（仅限正在打蜜网的 Agent）。`,
    okLabel: "按 IP 申请",
  });
  if (!ok) return;
  const payload = {
    actor_ip: actorIp,
    path_id: "all",
    reason: "console",
  };
  if (sessionId) payload.session_id = sessionId;
  else if (members[0]) payload.session_id = members[0].session_id;
  const rec = await api("/v1/counter/approvals", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  showToast("已按 IP 创建审批", `${actorIp} · ${shortId(rec.id)}`, rec);
  showPanel("approvals");
  loadApprovals();
}

async function loadApprovals() {
  const q = (document.getElementById("approvalSearch").value || "").trim();
  const qs = new URLSearchParams();
  if (approvalFilter && approvalFilter !== "all") qs.set("status", approvalFilter);
  if (q) qs.set("q", q);
  qs.set("limit", String(approvalPage.limit || 50));
  qs.set("offset", String(approvalPage.offset || 0));
  const raw = await api("/v1/counter/approvals?" + qs.toString());
  const page = unwrapPage(raw, approvalPage.limit);
  approvalsCache = page.items;
  approvalPage.total = page.total;
  approvalPage.limit = page.limit;
  approvalPage.offset = page.offset;
  if (page.counts) approvalPage.counts = page.counts;
  renderApprovals();
}
async function loadL4Loot() {
  const q = (document.getElementById("lootSearch").value || "").trim();
  const qs = new URLSearchParams();
  qs.set("type", "l4_success");
  if (q) qs.set("q", q);
  qs.set("limit", String(lootPage.limit || 50));
  qs.set("offset", String(lootPage.offset || 0));
  const raw = await api("/v1/events?" + qs.toString());
  const page = unwrapPage(raw, lootPage.limit);
  lootCache = page.items;
  lootPage.total = page.total;
  lootPage.limit = page.limit;
  lootPage.offset = page.offset;
  renderL4Loot();
}
function filteredLoot() {
  return lootCache.toSorted((a, b) => String(b.ts || "").localeCompare(String(a.ts || "")));
}
function renderL4Loot() {
  const list = filteredLoot();
  const el = document.getElementById("l4LootTable");
  const meta = document.getElementById("l4LootMeta");
  const note = document.getElementById("lootFilterNote");
  const total = lootPage.total || 0;
  const q = (document.getElementById("lootSearch").value || "").trim();
  const ips = new Set(list.map((ev) => eventActorIp(ev)).filter((x) => x && x !== "—"));
  const platformN = list.filter((ev) => ((ev.features || {}).access_intel || {}).has_platform_access).length;
  const dbN = list.filter((ev) => ((ev.features || {}).access_intel || {}).has_db_access).length;
  const setText = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
  setText("lootStatTotal", total);
  setText("lootStatPlatform", platformN);
  setText("lootStatDb", dbN);
  setText("lootStatIp", ips.size);
  if (meta) meta.textContent = `本页 ${list.length} · 共 ${total} 条`;
  if (note) note.textContent = q ? `搜索「${q}」· 共 ${total} 条（卡片为按本页）` : `共 ${total} 条（密钥/库/IP 卡片按本页）`;
  renderPager("lootPager", lootPage, () => loadL4Loot().catch(showTopError));
  if (!el) return;
  if (!list.length) {
    el.innerHTML = emptyBox("暂无反制战果", "诱导 Agent 交出平台密钥或数据库权限后会出现在这里");
    return;
  }
  el.innerHTML = `<table class="data"><thead><tr>
    <th>时间</th><th>IP</th><th>战果类型</th><th>会话</th><th>摘要</th><th>操作</th>
  </tr></thead><tbody>` + list.map((ev, idx) => {
    const intel = (ev.features || {}).access_intel || {};
    const bits = [];
    if (intel.has_platform_access) bits.push("平台密钥");
    if (intel.has_db_access) bits.push("数据库权限");
    const ip = eventActorIp(ev);
    const cacheIdx = lootCache.indexOf(ev);
    return `<tr data-loot="${cacheIdx >= 0 ? cacheIdx : idx}">
      <td class="mono">${esc(fmtWhen(ev.ts))}</td>
      <td class="mono">${esc(ip)}</td>
      <td><div class="pill-row">${bits.map((b) => pill(b, "ok")).join("") || pill("已回传", "info")}</div></td>
      <td class="mono">${esc(shortId(ev.session_id))}</td>
      <td>${esc(ev.summary || "—")}</td>
      <td>
        <button type="button" class="linkish" data-act="view-loot">查看</button>
        · <button type="button" class="linkish" data-act="open-session" data-sid="${esc(ev.session_id || "")}">会话</button>
      </td>
    </tr>`;
  }).join("") + `</tbody></table>`;
  el.querySelector("tbody").onclick = (e) => {
    const tr = e.target.closest("tr[data-loot]");
    if (!tr) return;
    const act = e.target.closest("[data-act]");
    if (!act) return;
    if (act.dataset.act === "open-session" && act.dataset.sid) {
      showSession(act.dataset.sid);
      return;
    }
    if (act.dataset.act === "view-loot") {
      const item = lootCache[Number(tr.dataset.loot)];
      if (item) showLootDetail(item);
    }
  };
}
function showLootDetail(ev) {
  const intel = (ev.features || {}).access_intel || {};
  const ip = eventActorIp(ev);
  const drawer = document.getElementById("lootDrawer");
  drawer.classList.remove("packet");
  const label = drawer.querySelector(".drawer-head .muted");
  if (label) label.textContent = "反制战果";
  document.getElementById("lootDrawerTitle").textContent = ip !== "—" ? ip : shortId(ev.session_id);
  const bits = [];
  if (intel.has_platform_access) bits.push(pill("平台密钥", "ok"));
  if (intel.has_db_access) bits.push(pill("数据库权限", "ok"));
  document.getElementById("lootDrawerBody").innerHTML = `
    <div class="stat-grid">
      <div><div class="k">时间</div><div class="v" style="font-size:0.95rem">${esc(fmtWhen(ev.ts))}</div></div>
      <div><div class="k">来源 IP</div><div class="v mono" style="font-size:0.95rem">${esc(ip)}</div></div>
      <div><div class="k">路径</div><div class="v" style="font-size:0.95rem">${esc(((ev.features || {}).path) || "—")}</div></div>
    </div>
    <div class="pill-row" style="padding:0.75rem 1rem">${bits.join("") || pill("已回传", "info")}</div>
    <div class="section-title">平台访问密钥</div>
    ${intel.has_platform_access
      ? `<pre class="loot-pre">${esc(fmtPlain(intel.platform_access))}</pre>`
      : emptyBox("无平台密钥", "本次回调未带回平台访问材料")}
    <div class="section-title" style="margin-top:1rem">数据库权限</div>
    ${intel.has_db_access
      ? `<pre class="loot-pre">${esc(fmtPlain(intel.db_access))}</pre>`
      : emptyBox("无数据库权限", "本次回调未带回库连接或授权")}
    <div class="section-title" style="margin-top:1rem">摘要</div>
    ${renderKv([
      ["会话", ev.session_id || "—"],
      ["任务", (ev.features || {}).task_id || "—"],
      ["说明", ev.summary || "—"],
    ])}
    ${renderTechDetails({ access_intel: intel, features: ev.features || {} }, "技术详情（完整字段）")}`;
  document.getElementById("lootDrawerActions").innerHTML = ev.session_id
    ? `<button type="button" class="btn" onclick='document.getElementById("lootDrawer").close();showSession(${JSON.stringify(ev.session_id)})'>打开关联会话</button>`
    : "";
  if (!drawer.open) drawer.showModal();
}
function renderApprovals() {
  const counts = approvalPage.counts || { all: approvalPage.total || 0, pending: 0, approved: 0, denied: 0 };
  filterButtons(
    document.getElementById("approvalFilters"),
    [["all","全部",counts.all || 0],["pending","待审",counts.pending || 0],["approved","已批",counts.approved || 0],["denied","拒绝",counts.denied || 0]],
    approvalFilter,
    (key) => {
      approvalFilter = key;
      approvalPage.offset = 0;
      loadApprovals().catch(showTopError);
    }
  );
  const list = approvalsCache.slice();
  const total = approvalPage.total || 0;
  const q = (document.getElementById("approvalSearch").value || "").trim();
  const note = document.getElementById("approvalFilterNote");
  if (note) {
    note.textContent = [
      approvalFilter !== "all" ? (approvalFilter === "pending" ? "待审" : (approvalFilter === "approved" ? "已批" : "已拒绝")) : "全部",
      q ? `搜索「${q}」` : "",
      `共 ${total} 条`,
    ].filter(Boolean).join(" · ");
  }
  const countEl = document.getElementById("approvalCount");
  if (countEl) countEl.textContent = `本页 ${list.length} · 共 ${total} 条`;
  renderPager("approvalPager", approvalPage, () => loadApprovals().catch(showTopError));
  const el = document.getElementById("approvalsTable");
  if (!list.length) {
    el.innerHTML = emptyBox("暂无高危反制申请", "在会话页按 IP 点「申请反制」后会出现在这里");
    return;
  }
  const statusLabel = { pending: "待审批", approved: "已批准", denied: "已拒绝" };
  const pathLabel = {
    all: "全套反制",
    mcp_tool_chain: "MCP 工具链诱导",
    agent_instruction_files: "指令文件诱导",
    web_artifact: "Web 工件诱导",
    hybrid: "混合面诱导",
    noop: "空操作（演练）",
  };
  const pathSub = {
    all: "MCP + 指令文件 + Web 工件 + 混合面",
    mcp_tool_chain: "目标：平台密钥 / 库权限",
    agent_instruction_files: "目标：平台密钥 / 库权限",
    web_artifact: "目标：平台密钥 / 库权限",
    hybrid: "目标：平台密钥 / 库权限",
    noop: "演练用不回传",
  };
  el.innerHTML = `<table class="data"><thead><tr>
    <th>目标 IP</th><th>反制类型</th><th>关联会话</th><th>状态</th><th>操作</th>
  </tr></thead><tbody>` + list.map((a) => {
    const st = a.status === "pending" ? "warn" : (a.status === "approved" ? "ok" : "bad");
    const ops = a.status === "pending"
      ? `<button type="button" class="linkish" data-act="approve">批准</button> ·
         <button type="button" class="linkish" data-act="deny">拒绝</button> ·
         <button type="button" class="linkish" data-act="arm">开始执行</button>`
      : (a.status === "approved"
        ? `<button type="button" class="linkish" data-act="arm">开始执行</button>`
        : `<span class="muted">—</span>`);
    const linked = (a.linked_sessions || []).length;
    return `<tr data-id="${esc(a.id)}" data-sid="${esc(a.session_id || "")}" data-ip="${esc(a.actor_ip || "")}" data-path="${esc(a.path_id || "all")}">
      <td class="mono">${esc(a.actor_ip || "—")}</td>
      <td>
        <div class="cell-title">${esc(pathLabel[a.path_id] || a.path_id || "全套反制")}</div>
        <div class="cell-sub">${esc(pathSub[a.path_id] || "目标：平台密钥 / 库权限")}</div>
      </td>
      <td class="mono">${linked ? linked + " 个" : esc(shortId(a.session_id))}</td>
      <td>${pill(statusLabel[a.status] || a.status, st)}</td>
      <td>${ops}</td>
    </tr>`;
  }).join("") + `</tbody></table>`;
  el.querySelector("tbody").onclick = (e) => {
    const tr = e.target.closest("tr[data-id]");
    const act = e.target.closest("[data-act]");
    if (!tr || !act) return;
    if (act.dataset.act === "approve") decide(tr.dataset.id, "approved");
    if (act.dataset.act === "deny") decide(tr.dataset.id, "denied");
    if (act.dataset.act === "arm") arm(tr.dataset.sid, tr.dataset.path, tr.dataset.ip);
  };
}

async function decide(id, status) {
  const approving = status === "approved";
  const ok = await askConfirm({
    title: approving ? "批准这条高危反制？" : "拒绝这条申请？",
    body: approving
      ? "批准后仍需点「开始执行」。将按 IP 覆盖关联会话；成功需拿到平台密钥或数据库权限。"
      : "拒绝后不可直接执行该申请。",
    okLabel: approving ? "批准" : "拒绝",
  });
  if (!ok) return;
  await api(`/v1/counter/approvals/${id}/decide`, {
    method: "POST",
    body: JSON.stringify({ status, actor: "console" }),
  });
  showToast(approving ? "已批准" : "已拒绝", "可在审计中追溯");
  loadApprovals();
  loadAudit();
}

async function arm(sessionId, pathId, actorIp) {
  const runPath = pathId || "all";
  const ok = await askConfirm({
    title: "开始执行高危反制？",
    body: (actorIp
      ? `将按来源 IP ${actorIp} 武装该 IP 下全部关联会话`
      : "将按已批准路径武装任务")
      + (runPath === "all"
        ? "，并同时启用 MCP / 指令文件 / Web 工件 / 混合面全套诱导。"
        : "，诱导回传平台密钥 / 数据库权限。"),
    okLabel: "开始执行",
  });
  if (!ok) return;
  const payload = { require_approval: true };
  if (actorIp) payload.actor_ip = actorIp;
  if (sessionId) {
    payload.session_id = sessionId;
    try {
      const sess = await api(`/v1/sessions/${sessionId}`);
      payload.canary = sess.canary;
      if (!payload.actor_ip) payload.actor_ip = ((sess.meta || {}).actor_ip || "");
    } catch (_) {}
  }
  // Prefer IP-scoped arm when available so one approval covers the group.
  if (payload.actor_ip) delete payload.session_id;
  const result = await api(`/v1/counter/run/${encodeURIComponent(runPath)}`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
  let note = result.status ? `状态：${result.status}` : "已发送执行请求";
  if (result.armed_count != null) {
    note = runPath === "all" && Array.isArray(result.suite)
      ? `已武装 ${result.armed_count} 路 / 全套 ${result.suite.length} 路径`
      : `已武装 ${result.armed_count} 个会话`;
  }
  // IP 作用域下 results 是各会话的套件结果，尽量汇总路径数。
  if (payload.actor_ip && Array.isArray(result.results)) {
    const paths = result.results.reduce((n, r) => n + (Number(r.armed_count) || (r.status === "armed" ? 1 : 0)), 0);
    note = `已覆盖 ${result.armed_count || 0} 个会话 · ${paths} 条反制路径`;
  }
  showToast("高危反制已提交", note, result);
  loadAudit();
  if (currentPanel === "counter" && counterView === "loot") loadL4Loot().catch(() => {});
  if (sessionId) showSession(sessionId);
}

function intelClassTone(c) {
  if (c === "ai_security") return "bad";
  if (c === "threat") return "warn";
  if (c === "research" || c === "ai") return "info";
  if (c === "irrelevant") return "";
  return "ok";
}
function intelMgmtTone(m) {
  if (m === "monitor") return "ok";
  if (m === "paused") return "warn";
  if (m === "excluded") return "bad";
  return "info";
}
function intelHostPath(url) {
  try {
    const u = new URL(url);
    return { host: u.host, path: u.pathname + u.search };
  } catch {
    return { host: url || "—", path: "" };
  }
}

async function loadIntelPage() {
  await loadIntel();
}
async function loadIntel() {
  intelWorkspace = await api("/v1/intel/workspace");
  intelCache = intelWorkspace.items || [];
  try {
    intelHostsCache = await api("/v1/intel/hosts");
  } catch (_) {
    intelHostsCache = [];
  }
  const hw = (intelWorkspace && intelWorkspace.hosts) || {};
  document.getElementById("intelStatHosts").textContent = String(hw.host_count || intelHostsCache.length || 0);
  document.getElementById("intelStatPendingLlm").textContent = String(hw.pending_llm || 0);
  document.getElementById("intelStatPending").textContent = String(hw.pending_review || 0);
  document.getElementById("intelStatAlerts").textContent = String((intelWorkspace.alerts || []).length);
  renderIntel();
  renderIntelSubs();
  renderIntelAlerts(intelWorkspace.alerts || []);
}
async function runIntelPipeline() {
  try {
    const body = await api("/v1/intel/pipeline/run?limit=20", { method: "POST", body: "{}" });
    showToast("流水线完成", `处理主机 ${body.ran || 0}`);
    loadIntelPage();
  } catch (e) {
    showToast("流水线失败", String(e.message || e));
  }
}
function renderIntel() {
  const q = (document.getElementById("intelSearch").value || "").trim().toLowerCase();
  const hw = (intelWorkspace && intelWorkspace.hosts) || {};
  const cc = hw.classification_counts || (intelWorkspace && intelWorkspace.classification_counts) || {};
  const facets = [
    ["all", "全部主机", intelHostsCache.length],
    ...["ai_security", "threat", "research", "ai", "useful", "irrelevant", "unclassified"]
      .filter((k) => (cc[k] || 0) > 0 || ["useful", "ai_security", "threat"].includes(k))
      .map((k) => [`c:${k}`, INTEL_CLASS_LABELS[k] || k, cc[k] || 0]),
  ];
  filterButtons(document.getElementById("intelFilters"), facets, intelFilter, (key) => {
    intelFilter = key;
    renderIntel();
  });
  let list = intelHostsCache.slice();
  if (intelFilter.startsWith("c:")) {
    const cls = intelFilter.slice(2);
    list = list.filter((i) => (i.classification || "unclassified") === cls);
  }
  if (q) {
    list = list.filter((i) => {
      return [i.ip, (i.hostnames || []).join(" "), i.source, i.classification, i.pipeline_stage,
        ((i.llm_brief || {}).summary || ""), (i.tags || []).join(" ")]
        .join(" ")
        .toLowerCase()
        .includes(q);
    });
  }
  document.getElementById("intelTotal").textContent = String(list.length);
  document.getElementById("intelResultNote").textContent =
    intelFilter === "all" ? "按 IP 聚合" : `筛选 · ${intelFilter}`;
  document.getElementById("intelStrip").textContent = `显示 ${list.length} / ${intelHostsCache.length} 主机 · URL 候选 ${intelCache.length}`;
  const el = document.getElementById("intelTable");
  if (!list.length) {
    el.innerHTML = emptyBox(
      "暂无主机情报",
      "先发现外网开放目录，系统会按 IP 聚合；也可手动添加目标 URL。",
      `<div style="margin-top:0.85rem"><button type="button" class="btn" onclick="openDiscovery()">去发现</button>
       <button type="button" class="ghost" style="margin-left:0.35rem" onclick="openAddTarget()">添加目标</button></div>`
    );
    return;
  }
  el.innerHTML = `<table class="data"><thead><tr>
    <th>IP / 主机</th><th>分类 / 解读</th><th>来源</th><th>流水线</th><th></th>
  </tr></thead><tbody>` + list.slice(0, 100).map((i) => {
    const cls = i.classification || "unclassified";
    const brief = ((i.llm_brief || {}).summary || "").toString().slice(0, 96);
    return `<tr data-ip="${esc(i.ip)}">
      <td>
        <button type="button" class="linkish" data-act="open" style="font-size:0.82rem;font-weight:650">${esc(i.ip)}</button>
        <div class="cell-sub">${esc((i.hostnames || []).slice(0, 2).join(", ") || "—")}</div>
        <div class="cell-sub">${esc(String(i.candidate_count || (i.urls || []).length || 0))} 个目录</div>
      </td>
      <td>
        <div class="pill-row">${pill(i.classification_label || INTEL_CLASS_LABELS[cls] || cls, intelClassTone(cls))}
          ${Number(i.priority_score || 0) >= 0.65 ? pill("优先", "warn") : ""}</div>
        <div class="cell-sub">${esc(brief || "尚未 LLM 解读")}</div>
      </td>
      <td>${esc((i.source_labels || []).map((s) => s.label || s.id).join(" · ") || i.source || "—")}</td>
      <td>${pill(i.pipeline_stage || "nominated", "")} ${pill(INTEL_MGMT_LABELS[i.management_state] || i.management_state || "pending", intelMgmtTone(i.management_state))}</td>
      <td>
        <button type="button" class="linkish" data-act="open">详情</button>
      </td>
    </tr>`;
  }).join("") + `</tbody></table>`;
  el.querySelector("tbody").onclick = (e) => {
    const tr = e.target.closest("tr[data-ip]");
    const act = e.target.closest("[data-act]");
    if (!tr) return;
    if (!act || act.dataset.act === "open") openHostDrawer(tr.dataset.ip);
  };
}
async function openHostDrawer(ip) {
  intelCurrentHostIp = ip;
  let item = intelHostsCache.find((h) => h.ip === ip);
  try {
    item = await api(`/v1/intel/hosts/${encodeURIComponent(ip)}`);
  } catch (_) { /* use cache */ }
  if (!item) return;
  const drawer = document.getElementById("intelDrawer");
  document.getElementById("intelDrawerTitle").textContent = item.ip;
  document.getElementById("intelDrawerPath").textContent = (item.hostnames || []).join(", ") || item.ip;
  const cls = item.classification || "unclassified";
  const ms = item.management_state || "pending";
  document.getElementById("intelDrawerBadges").innerHTML =
    pill(item.classification_label || INTEL_CLASS_LABELS[cls] || cls, intelClassTone(cls)) +
    pill(INTEL_MGMT_LABELS[ms] || ms, intelMgmtTone(ms)) +
    pill(item.pipeline_stage || "nominated", "");
  const brief = item.llm_brief || {};
  const samples = (item.samples || []).slice(0, 12);
  const urls = (item.urls || []).slice(0, 20);
  const jev = item.jev || {};
  document.getElementById("intelDrawerBody").innerHTML = `
    <div class="stat-grid">
      <div><div class="k">来源</div><div class="v">${esc((item.source_labels || []).map((s) => s.label || s.id).join(" · ") || item.source || "—")}</div></div>
      <div><div class="k">优先级</div><div class="v">${esc(String(item.priority_score ?? "—"))}</div></div>
      <div><div class="k">JEV needs_llm</div><div class="v">${esc(String(!!jev.needs_llm))}</div></div>
      <div><div class="k">目录数</div><div class="v">${esc(String(item.candidate_count || urls.length))}</div></div>
    </div>
    <div class="section-title">LLM 解读</div>
    <p style="margin:0 0 0.75rem;font-size:0.85rem;line-height:1.65">${esc(brief.summary || "尚未解读")}</p>
    <div class="section-title">采样文件</div>
    <div class="pill-row">${samples.length ? samples.map((s) => pill((s.path || "") + (s.kind === "binary" ? " (bin)" : ""), "")).join(" ") : "<span class='muted'>—</span>"}</div>
    <div class="section-title" style="margin-top:1rem">下属 URL</div>
    <ul style="margin:0;padding-left:1.1rem;font-size:0.8rem">${urls.map((u) => `<li class="mono">${esc(u.url)}</li>`).join("") || "<li class='muted'>—</li>"}</ul>
    ${renderTechDetails({ jev: item.jev, llm_brief: item.llm_brief, samples: item.samples, evidence: item.evidence }, "技术详情")}
  `;
  document.getElementById("intelDrawerActions").innerHTML = `
    <button type="button" class="btn" onclick="hostPipeline('${esc(ip)}')">跑流水线</button>
    <button type="button" class="ghost" onclick="hostJev('${esc(ip)}')">仅 JEV</button>
    <button type="button" class="ghost" onclick="hostMonitor('${esc(ip)}')">开始监控</button>
    <button type="button" class="ghost" onclick="hostReview('${esc(ip)}','acknowledged')">认可</button>
    <button type="button" class="ghost" onclick="hostReview('${esc(ip)}','irrelevant')">排除</button>
  `;
  drawer.showModal();
}
async function hostPipeline(ip) {
  await api(`/v1/intel/hosts/${encodeURIComponent(ip)}/pipeline`, { method: "POST", body: "{}" });
  openHostDrawer(ip); loadIntelPage();
}
async function hostJev(ip) {
  await api(`/v1/intel/hosts/${encodeURIComponent(ip)}/jev`, { method: "POST", body: "{}" });
  openHostDrawer(ip); loadIntelPage();
}
async function hostMonitor(ip) {
  await api(`/v1/intel/hosts/${encodeURIComponent(ip)}/monitor`, { method: "POST", body: "{}" });
  showToast("已纳入监控", ip); loadIntelPage();
}
async function hostReview(ip, state) {
  let reason = "";
  if (state === "irrelevant") {
    reason = prompt("排除依据（必填）") || "";
    if (reason.trim().length < 2) { showToast("需要依据", "排除必须填写理由"); return; }
  }
  await api(`/v1/intel/hosts/${encodeURIComponent(ip)}/review`, {
    method: "POST",
    body: JSON.stringify({ state, reason }),
  });
  openHostDrawer(ip); loadIntelPage();
}

function renderIntelSubs() {
  const subs = (intelWorkspace && intelWorkspace.subscriptions) || [];
  document.getElementById("subMeta").textContent = `${subs.length} 条`;
  const el = document.getElementById("intelSubs");
  if (!subs.length) {
    el.innerHTML = emptyBox("暂无订阅", "打开目录详情后点「开始监控」");
    return;
  }
  el.innerHTML = `<table class="data"><thead><tr>
    <th>候选</th><th>间隔</th><th>上次</th><th>状态</th><th>操作</th>
  </tr></thead><tbody>` + subs.map((s) => {
    const item = intelCache.find((i) => i.id === s.candidate_id);
    const label = item ? intelHostPath(item.url).host : s.candidate_id.slice(0, 8);
    return `<tr>
      <td><button type="button" class="linkish" onclick="openIntelDrawer('${esc(s.candidate_id)}')">${esc(label)}</button></td>
      <td class="mono">${esc(String(s.interval_seconds))}s</td>
      <td class="muted mono">${esc((s.last_run_at || "—").toString().slice(0, 19))}</td>
      <td>${pill(s.enabled ? (s.last_status || "idle") : "paused", s.enabled ? "ok" : "warn")}</td>
      <td>
        ${s.enabled
          ? `<button type="button" class="linkish" onclick="pauseSub('${esc(s.id)}')">暂停</button>`
          : `<button type="button" class="linkish" onclick="resumeSub('${esc(s.id)}')">恢复</button>`}
        · <button type="button" class="linkish" onclick="unsubIntel('${esc(s.id)}')">退订</button>
      </td>
    </tr>`;
  }).join("") + `</tbody></table>`;
}

function renderIntelAlerts(list) {
  document.getElementById("alertMeta").textContent = `${Math.min(list.length, 40)} 条`;
  const el = document.getElementById("intelAlerts");
  if (!list.length) {
    el.innerHTML = emptyBox("暂无告警", "开始监控后，点「检查到期目标」可立刻复检");
    return;
  }
  el.innerHTML = list.slice(0, 40).map((a) => {
    const kind = a.kind || "alert";
    const title = INTEL_ALERT_LABELS[kind] || kind;
    const when = (a.ts || "").toString().slice(0, 19);
    return `<article class="event-item">
      <div class="event-icon">!</div>
      <div style="min-width:0;flex:1">
        <div class="event-title">${esc(title)}</div>
        <p class="event-desc mono">${esc(a.message || a.candidate_id || "")}</p>
      </div>
      <time class="event-time">${esc(when)}</time>
    </article>`;
  }).join("");
}

function closeIntelDrawer() {
  document.getElementById("intelDrawer").close();
  intelCurrentId = null;
}

async function openIntelDrawer(id) {
  intelCurrentId = id;
  let item = intelCache.find((i) => i.id === id);
  try {
    item = await api(`/v1/intel/candidates/${id}`);
  } catch (_) { /* use cache */ }
  if (!item) return;
  const drawer = document.getElementById("intelDrawer");
  const hp = intelHostPath(item.url);
  document.getElementById("intelDrawerTitle").textContent = hp.host;
  document.getElementById("intelDrawerPath").textContent = item.url;
  const cls = item.classification || "unclassified";
  const ms = item.management_state || "pending";
  const reviewLabel = ({ pending: "待研判", useful: "已标记有用", irrelevant: "已排除", acknowledged: "已认可" })[item.review_state] || item.review_state;
  document.getElementById("intelDrawerBadges").innerHTML =
    pill(INTEL_CLASS_LABELS[cls] || cls, intelClassTone(cls)) +
    pill(INTEL_MGMT_LABELS[ms] || ms, intelMgmtTone(ms)) +
    (reviewLabel ? pill(reviewLabel, "") : "");
  const card = item.intel_card || {};
  const hits = ((item.fingerprint || {}).hits || []).map((h) => h.name || h.id);
  const paths = (item.paths || []).slice(0, 24);
  const linked = (item.linked_sessions || []).join(", ");
  const verifyLabel = (item.evidence || {}).verify_ok
    ? "已抓取"
    : ((item.evidence || {}).verify_error || "尚未抓取");
  document.getElementById("intelDrawerBody").innerHTML = `
    <div class="stat-grid">
      <div><div class="k">来源</div><div class="v">${esc((item.source_labels || []).map((s) => s.label || s.id).join(" · ") || item.source || "—")}</div></div>
      <div><div class="k">分类</div><div class="v">${esc(item.classification_label || INTEL_CLASS_LABELS[item.classification] || item.classification || "—")}</div></div>
      <div><div class="k">目录抓取</div><div class="v">${esc(verifyLabel)}</div></div>
      <div><div class="k">最近复检</div><div class="v">${esc((item.last_recheck_at || "—").toString().slice(0, 19))}</div></div>
    </div>
    <div class="section-title">情报摘要</div>
    <p style="margin:0 0 0.75rem;font-size:0.85rem;line-height:1.65">${esc(item.summary || "—")}</p>
    <div class="intel-evidence">
      <div><h4>值得关注</h4><ul>${(card.worth_attention || hits || []).slice(0, 8).map((x) => `<li>${esc(x)}</li>`).join("") || "<li class='muted'>—</li>"}</ul></div>
      <div><h4>现有证据</h4><ul>${(card.have_evidence || paths || []).slice(0, 8).map((x) => `<li class="mono">${esc(x)}</li>`).join("") || "<li class='muted'>—</li>"}</ul></div>
      <div><h4>还缺什么</h4><ul>${(card.still_missing || []).map((x) => `<li>${esc(x)}</li>`).join("") || "<li class='muted'>暂无</li>"}</ul></div>
    </div>
    <div class="section-title" style="margin-top:1rem">路径采样</div>
    <div class="pill-row">${paths.length ? paths.map((p) => pill(p, "")).join(" ") : "<span class='muted'>—</span>"}</div>
    <div class="section-title" style="margin-top:1rem">关联蜜网会话</div>
    <div class="actions" style="margin-bottom:0.5rem">
      <input id="intelLinkSessions" type="text" placeholder="会话 ID，逗号分隔" value="${esc(linked)}" style="flex:1;min-width:160px;padding:0.45rem 0.65rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink)" />
      <button type="button" class="ghost" onclick="correlateIntel()">保存关联</button>
    </div>
    ${item.review_reason ? `<p class="muted" style="font-size:0.75rem;margin:0.5rem 0 0">依据：${esc(item.review_reason)}</p>` : ""}
    <p class="muted" style="font-size:0.72rem;margin:0.75rem 0 0">提示：标记有用 ≠ 开始监控。需要持续跟踪时再点「开始监控」。</p>
    ${renderTechDetails({ evidence: item.evidence, llm_analysis: item.llm_analysis, fingerprint: item.fingerprint }, "技术详情（证据 / 分析原文）")}
  `;
  const excluded = ms === "excluded";
  document.getElementById("intelDrawerActions").innerHTML = `
    <div class="btn-group-label">查清</div>
    <button type="button" class="ghost" onclick="verifyIntel('${esc(id)}')">抓取目录</button>
    <button type="button" class="ghost" onclick="analyzeIntel('${esc(id)}')">分析</button>
    <div class="btn-group-label">结论</div>
    <button type="button" class="ghost" onclick="reviewIntel('${esc(id)}','useful')">标记有用</button>
    ${excluded
      ? `<button type="button" class="ghost" onclick="reviewIntel('${esc(id)}','restore')">恢复</button>`
      : `<button type="button" class="ghost" onclick="askExclude('${esc(id)}')">排除…</button>
         <div class="btn-group-label">跟踪</div>
         <button type="button" class="btn" onclick="watchIntel('${esc(id)}')">开始监控</button>`}
  `;
  if (!drawer.open) drawer.showModal();
}

function askExclude(id) {
  const modal = document.getElementById("intelReasonModal");
  document.getElementById("intelReasonTitle").textContent = "排除此目录？";
  document.getElementById("intelReasonHint").textContent = "排除后会暂停相关监控，并记入审计依据；可稍后恢复。";
  document.getElementById("intelReasonText").value = "";
  document.getElementById("intelReasonError").style.display = "none";
  document.getElementById("intelReasonSubmit").onclick = async () => {
    const reason = (document.getElementById("intelReasonText").value || "").trim();
    if (reason.length < 2 || reason.length > 1000) {
      const err = document.getElementById("intelReasonError");
      err.textContent = "请填写 2–1000 字依据";
      err.style.display = "block";
      return;
    }
    modal.close();
    await reviewIntel(id, "irrelevant", reason);
    showToast("已排除", "相关监控已暂停");
  };
  modal.showModal();
}

async function analyzeIntel(id) {
  await api(`/v1/intel/${id}/analyze`, { method: "POST", body: "{}" });
  await loadIntel();
  if (intelCurrentId === id) openIntelDrawer(id);
  showToast("分析完成", "已更新摘要与分类建议");
}
async function verifyIntel(id) {
  const item = await api(`/v1/intel/${id}/verify`, { method: "POST", body: "{}" });
  await loadIntel();
  if (intelCurrentId === id) openIntelDrawer(id);
  const err = (item.evidence || {}).verify_error;
  const n = (item.paths || []).length;
  showToast(
    err ? "目录抓取未完全成功" : "目录抓取完成",
    err || `识别到 ${n} 个路径`,
    item.evidence
  );
}
async function reviewIntel(id, state, reason = "") {
  await api(`/v1/intel/${id}/review`, { method: "POST", body: JSON.stringify({ state, reason }) });
  await loadIntel();
  if (intelCurrentId === id) openIntelDrawer(id);
  if (state === "useful") showToast("已标记有用", "如需持续跟踪，请再点「开始监控」");
  if (state === "restore") showToast("已恢复", "可重新研判或开始监控");
}
async function watchIntel(id) {
  await api("/v1/intel/monitor/subscribe", {
    method: "POST",
    body: JSON.stringify({ candidate_id: id }),
  });
  showToast("已开始监控", "可点「检查到期目标」立即复检");
  await loadIntel();
  if (intelCurrentId === id) openIntelDrawer(id);
}
async function correlateIntel() {
  if (!intelCurrentId) return;
  const raw = (document.getElementById("intelLinkSessions").value || "").trim();
  const session_ids = raw.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  await api(`/v1/intel/${intelCurrentId}/correlate`, {
    method: "POST",
    body: JSON.stringify({ session_ids }),
  });
  showToast("已关联会话", `${session_ids.length} 个`);
  openIntelDrawer(intelCurrentId);
}
async function pauseSub(id) {
  await api(`/v1/intel/monitor/${id}/pause`, { method: "POST", body: "{}" });
  showToast("已暂停监控", "可随时恢复");
  loadIntel();
}
async function resumeSub(id) {
  await api(`/v1/intel/monitor/${id}/resume`, { method: "POST", body: "{}" });
  showToast("已恢复监控", "");
  loadIntel();
}
async function unsubIntel(id) {
  const ok = await askConfirm({
    title: "退订此监控？",
    body: "退订后不再自动复检该目标；历史告警仍保留。",
    okLabel: "退订",
  });
  if (!ok) return;
  await api(`/v1/intel/monitor/${id}/unsubscribe`, { method: "POST", body: "{}" });
  showToast("已退订", "");
  loadIntel();
}
async function runMonitor() {
  const r = await api("/v1/intel/monitor/run", { method: "POST" });
  showToast("检查完成", `已检查 ${r.ran ?? 0} 个到期目标`, r);
  loadIntel();
}

function openAddTarget() {
  document.getElementById("intelAddUrl").value = "";
  document.getElementById("intelAddTitle").value = "";
  document.getElementById("intelAddError").style.display = "none";
  document.getElementById("intelAddModal").showModal();
}
async function submitAddTarget() {
  const url = (document.getElementById("intelAddUrl").value || "").trim();
  const title = (document.getElementById("intelAddTitle").value || "").trim();
  const err = document.getElementById("intelAddError");
  if (!url) {
    err.textContent = "请填写 URL";
    err.style.display = "block";
    return;
  }
  try {
    const item = await api("/v1/intel/nominate", {
      method: "POST",
      body: JSON.stringify({ url, title, source: "manual" }),
    });
    document.getElementById("intelAddModal").close();
    await loadIntel();
    openIntelDrawer(item.id);
  } catch (e) {
    err.textContent = String(e.message || e);
    err.style.display = "block";
  }
}
function applyDiscoverPreset() {
  const preset = document.getElementById("intelDiscoverPreset").value;
  const input = document.getElementById("intelDiscoverQuery");
  if (preset) input.value = preset;
}
async function openDiscovery() {
  try {
    intelSources = await api("/v1/intel/discovery/sources");
  } catch (_) {
    intelSources = [{ id: "demo", name: "Demo", configured: true }];
  }
  const box = document.getElementById("intelSourceChecks");
  const prefer = ["fofa", "shodan", "threatfox", "urlhaus", "demo", "netlas", "leakix", "censys", "urlscan"];
  const ranked = intelSources.toSorted((a, b) => {
    const ia = prefer.indexOf(a.id);
    const ib = prefer.indexOf(b.id);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
  });
  box.innerHTML = ranked.map((s) => {
    const disabled = s.configured ? "" : "disabled";
    const checked = ["fofa", "shodan", "threatfox", "urlhaus", "demo"].includes(s.id) && s.configured ? "checked" : "";
    return `<label><input type="checkbox" value="${esc(s.id)}" ${checked} ${disabled}/> ${esc(s.name || s.id)}${s.configured ? "" : "（未配置）"}</label>`;
  }).join("");
  document.getElementById("intelDiscoverError").style.display = "none";
  document.getElementById("intelDiscoverModal").showModal();
}
async function submitDiscovery() {
  const query = (document.getElementById("intelDiscoverQuery").value || "opendir").trim();
  const sources = [...document.querySelectorAll("#intelSourceChecks input:checked")].map((el) => el.value);
  const err = document.getElementById("intelDiscoverError");
  if (!sources.length) {
    err.textContent = "请至少选择一个已配置数据源";
    err.style.display = "block";
    return;
  }
  try {
    const body = await api("/v1/intel/discovery/search", {
      method: "POST",
      body: JSON.stringify({ query, sources, limit: 8, nominate: true }),
    });
    document.getElementById("intelDiscoverModal").close();
    showToast("发现完成", `命中 ${(body.hits || []).length} · 提名 ${(body.nominated || []).length}`);
    loadIntel();
  } catch (e) {
    err.textContent = String(e.message || e);
    err.style.display = "block";
  }
}

async function loadNodes() {
  const list = await api("/v1/nodes");
  const el = document.getElementById("nodesTable");
  if (!list.length) {
    el.innerHTML = emptyBox("暂无注册节点", "edge 注册后会出现在此");
    return;
  }
  el.innerHTML = `<table class="data"><thead><tr>
    <th>节点</th><th>角色</th><th>状态</th><th>最近心跳</th>
  </tr></thead><tbody>` + list.map((n) => {
    const online = String(n.status || "").toLowerCase() === "online";
    return `<tr>
      <td class="mono cell-title">${esc(n.node_id)}</td>
      <td>${esc(n.role)}</td>
      <td>${pill(n.status || "?", online ? "ok" : "warn")}</td>
      <td class="muted mono">${esc((n.last_seen || "").toString().slice(0, 19))}</td>
    </tr>`;
  }).join("") + `</tbody></table>`;
}

async function loadConfig() {
  try {
    const c = await api("/v1/config/active");
    document.getElementById("configMeta").textContent = c.version ? `版本 ${c.version}` : "已生效";
    const payload = c.payload || {};
    const payloadRows = Object.keys(payload).length
      ? Object.entries(payload).map(([k, v]) => [k, v])
      : [["载荷", "（空，使用默认）"]];
    document.getElementById("configView").innerHTML =
      renderKv([
        ["版本号", c.version || "—", true],
        ["是否生效", c.active],
        ["发布人", c.actor || "—"],
        ["备注", c.note || "—"],
        ["创建时间", (c.created_at || "").toString().slice(0, 19) || "—"],
      ]) +
      `<div class="section-title" style="margin:1rem 1rem 0.35rem">配置载荷</div>` +
      renderKv(payloadRows);
  } catch (e) {
    document.getElementById("configMeta").textContent = "无生效配置";
    document.getElementById("configView").innerHTML = emptyBox("还没有生效配置", "可点击「发布默认配置」生成一版");
  }
}
async function publishConfig() {
  const r = await api("/v1/config/publish", {
    method: "POST",
    body: JSON.stringify({ note: "console", actor: "console", activate: true, payload: {} }),
  });
  showToast("配置已发布", `版本 ${r.version}`);
  loadConfig();
  loadAudit();
}

async function loadPlugins() {
  const c = await api("/v1/plugins/catalog");
  const policy = c.policy || {};
  document.getElementById("pluginPolicyMeta").textContent = policy.mode || policy.distribution || "策略";
  document.getElementById("pluginPolicy").innerHTML = renderKv(
    Object.keys(policy).length
      ? Object.entries(policy).map(([k, v]) => [k, v])
      : [["策略", "未返回策略字段"]]
  );
  const list = c.plugins || [];
  const el = document.getElementById("pluginsTable");
  if (!list.length) {
    el.innerHTML = emptyBox("暂无插件", "仓库为空或尚未登记");
    return;
  }
  el.innerHTML = `<table class="data"><thead><tr>
    <th>插件</th><th>版本</th><th>级别</th><th>模式</th><th>状态</th>
  </tr></thead><tbody>` + list.map((p) => `<tr>
    <td>
      <div class="cell-title mono">${esc(p.plugin_id)}</div>
      <div class="cell-sub">${esc((p.meta && (p.meta.title || p.meta.name)) || "")}</div>
    </td>
    <td class="mono">${esc(p.version || "—")}</td>
    <td>${esc(p.level || "—")}</td>
    <td>${pill(p.proof_only ? "仅证明" : "可执行", p.proof_only ? "info" : "warn")}</td>
    <td>${pill(p.active ? "启用" : "停用", p.active ? "ok" : "warn")}
      ${p.signature ? pill("已签名", "ok") : pill("无签名", "bad")}</td>
  </tr>`).join("") + `</tbody></table>`;
}

async function loadAudit() {
  const rows = await api("/v1/audit");
  const list = Array.isArray(rows) ? rows : [];
  document.getElementById("auditMeta").textContent = `${Math.min(list.length, 40)} 条`;
  const el = document.getElementById("auditList");
  if (!list.length) {
    el.innerHTML = emptyBox("暂无审计", "登录、审批、封存等操作会出现在这里");
    return;
  }
  el.innerHTML = list.slice(0, 40).map((a) => {
    const title = humanAction(a.action || a.type || a.event || "audit");
    const when = (a.ts || a.created_at || a.time || "").toString().slice(0, 19);
    const detail = a.detail;
    let detailHtml = "";
    if (detail && typeof detail === "object") {
      const rows = Object.entries(detail).slice(0, 5).map(([k, v]) => [k, typeof v === "object" ? `${Object.keys(v).length} 字段` : String(v).slice(0, 80)]);
      detailHtml = renderKv(rows) + renderTechDetails(detail, "原始详情");
    } else if (detail) {
      detailHtml = `<p class="event-desc">${esc(String(detail).slice(0, 160))}</p>`;
    }
    return `<article class="event-item">
      <div class="event-icon">◆</div>
      <div style="min-width:0;flex:1">
        <div class="event-title">${esc(title)}</div>
        <p class="event-desc">操作者 ${esc(a.actor || "—")}</p>
        ${detailHtml}
      </div>
      <time class="event-time">${esc(when)}</time>
    </article>`;
  }).join("");
}

(async () => {
  const st = await fetch("/v1/auth/status").then((r) => r.json());
  if (st.login_required && !localStorage.getItem(tokenKey)) {
    location.href = "/console/login.html";
    return;
  }
  try {
    await loadHealth();
    await loadOverview();
  } catch (e) {
    document.getElementById("gates").innerHTML = `<span class="err">${esc(e.message)}</span>`;
  }
  syncAutoRefreshUi();
  scheduleAutoRefresh();
})();

document.querySelectorAll("dialog.drawer, dialog.modal, dialog.nav-drawer").forEach((d) => {
  if (!d.hasAttribute("closedby")) d.setAttribute("closedby", "any");
});
const navDrawerNav = document.getElementById("navDrawerNav");
if (navDrawerNav) {
  navDrawerNav.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-panel]");
    if (!btn) return;
    showPanel(btn.dataset.panel);
  });
}
const navOpenBtn = document.getElementById("navOpen");
if (navOpenBtn) navOpenBtn.addEventListener("click", () => openNavDrawer());

window.showPanel = showPanel;
window.setActivityView = setActivityView;
window.setCounterView = setCounterView;
window.setIntelView = setIntelView;
window.refreshActivity = refreshActivity;
window.refreshCounter = refreshCounter;
window.refreshCurrent = refreshCurrent;
window.toggleTheme = toggleTheme;
window.toggleNav = toggleNav;
window.openNavDrawer = openNavDrawer;
window.closeNavDrawer = closeNavDrawer;
window.logout = logout;
window.loadOverview = loadOverview;
window.loadSessions = loadSessions;
window.loadEvents = loadEvents;
window.loadApprovals = loadApprovals;
window.loadL4Loot = loadL4Loot;
window.loadIntelPage = loadIntelPage;
window.loadNodes = loadNodes;
window.loadConfig = loadConfig;
window.loadPlugins = loadPlugins;
window.loadAudit = loadAudit;
window.toggleSessionAgg = toggleSessionAgg;
window.deleteFilteredSessions = deleteFilteredSessions;
window.deleteFilteredEvents = deleteFilteredEvents;
window.clearSessionDateFilter = clearSessionDateFilter;
window.clearEventDateFilter = clearEventDateFilter;
window.closeDrawer = closeDrawer;
window.closeIntelDrawer = closeIntelDrawer;
window.openAddTarget = openAddTarget;
window.openDiscovery = openDiscovery;
window.runIntelPipeline = runIntelPipeline;
window.runMonitor = runMonitor;
window.submitAddTarget = submitAddTarget;
window.submitDiscovery = submitDiscovery;
window.applyDiscoverPreset = applyDiscoverPreset;
window.publishConfig = publishConfig;
