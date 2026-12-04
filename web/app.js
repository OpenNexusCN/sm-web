"use strict";

const state = { csrf: "", session: null, page: "dashboard" };

const $ = (id) => document.getElementById(id);
const titles = {
  dashboard: ["控制室", "总览"],
  config: ["nginx 配置", "配置"],
  certs: ["SM2 / RSA", "证书"],
  shield: ["请求与响应", "防护"],
  firewall: ["默认拒绝", "防火墙"],
  knock: ["单包授权", "敲门"],
  logs: ["审计与访问", "日志"],
};

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "dataset") Object.assign(node.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k in node && typeof node[k] === "boolean") node[k] = v;
    else node.setAttribute(k, v);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

function toast(msg, isErr) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (isErr ? " err" : "");
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 4200);
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  if (state.csrf && opts.method && opts.method !== "GET") headers["X-CSRF-Token"] = state.csrf;
  const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers }));
  let body = null;
  try { body = await res.json(); } catch (_) { /* no body */ }
  if (res.status === 401 && path !== "/api/v1/login" && path !== "/api/v1/setup") {
    showAuth(false, "会话已过期，请重新登录");
    throw new Error("unauthorized");
  }
  if (!res.ok || !body || body.ok !== true) {
    throw new Error((body && body.error) || `HTTP ${res.status}`);
  }
  return body.data;
}

function showAuth(setupRequired, message) {
  $("app").hidden = true;
  $("auth").hidden = false;
  $("login-form").hidden = setupRequired;
  $("setup-form").hidden = !setupRequired;
  $("auth-error").textContent = message || "";
}

function showApp() {
  $("auth").hidden = true;
  $("app").hidden = false;
  setPage(state.page);
}

async function boot() {
  try {
    const s = await api("/api/v1/session");
    if (s.setup_required) {
      showAuth(true, "");
      return;
    }
    if (!s.authenticated) {
      showAuth(false, "");
      return;
    }
    state.csrf = s.csrf || "";
    state.session = s;
    showApp();
  } catch (e) {
    showAuth(false, e.message);
  }
}

async function doLogin(e) {
  e.preventDefault();
  $("auth-error").textContent = "";
  try {
    const d = await api("/api/v1/login", {
      method: "POST",
      body: JSON.stringify({ password: $("login-password").value }),
    });
    state.csrf = d.csrf;
    $("login-password").value = "";
    showApp();
  } catch (err) {
    $("auth-error").textContent = err.message;
  }
}

async function doSetup(e) {
  e.preventDefault();
  $("auth-error").textContent = "";
  const p1 = $("setup-password").value;
  const p2 = $("setup-password2").value;
  if (p1 !== p2) { $("auth-error").textContent = "两次口令不一致"; return; }
  try {
    const d = await api("/api/v1/setup", {
      method: "POST",
      body: JSON.stringify({ token: $("setup-token").value, password: p1 }),
    });
    state.csrf = d.csrf;
    ["setup-token", "setup-password", "setup-password2"].forEach((id) => { $(id).value = ""; });
    showApp();
  } catch (err) {
    $("auth-error").textContent = err.message;
  }
}

async function logout() {
  try { await api("/api/v1/logout", { method: "POST" }); } catch (_) { /* ignore */ }
  state.csrf = "";
  state.session = null;
  showAuth(false, "");
}

function setPage(page) {
  state.page = page;
  const meta = titles[page] || ["", page];
  $("page-eyebrow").textContent = meta[0];
  $("page-title").textContent = meta[1];
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.page === page);
  });
  render(page).catch((e) => {
    const c = $("content");
    clear(c);
    c.append(el("div", { class: "panel" }, el("p", { class: "error", text: e.message })));
  });
}

function render(page) {
  switch (page) {
    case "dashboard": return renderDashboard();
    case "config": return renderConfig();
    case "certs": return renderCerts();
    case "shield": return renderShield();
    case "firewall": return renderFirewall();
    case "knock": return renderKnock();
    case "logs": return renderLogs();
    default: return Promise.resolve();
  }
}

async function renderDashboard() {
  const c = $("content");
  clear(c);
  const s = await api("/api/v1/status");
  $("fw-chip").textContent = "firewall: " + (s.firewall_backend || "unavailable");
  $("fw-chip").className = "chip " + (s.firewall_backend ? "ok" : "warn");
  const certs = s.certs || [];
  const grid = el("div", { class: "grid" },
    stat("已配置站点", s.configured ? String(s.sites || 0) : "未配置"),
    stat("证书包", String(certs.length)),
    stat("敲门客户端", String(s.knock_clients || 0)),
    stat("防火墙", s.firewall_backend || "不可用"),
  );
  c.append(grid);
  const details = el("div", { class: "panel" },
    el("h3", { text: "运行信息" }),
    kv("安装前缀", s.prefix),
    kv("配置文件", s.config || "未创建"),
    kv("Guard", s.guard_enabled ? "enabled" : "disabled"),
    kv("敲门", s.knock_enabled ? "enabled" : "disabled"),
  );
  if (s.config_error) details.append(el("p", { class: "error", text: s.config_error }));
  c.append(details);
  const quick = el("div", { class: "panel" },
    el("h3", { text: "快捷操作" }),
    el("div", { class: "row" },
      el("button", { class: "btn", text: "编辑配置", onclick: () => setPage("config") }),
      el("button", { class: "btn", text: "生成证书", onclick: () => setPage("certs") }),
      el("button", { class: "btn", text: "查看日志", onclick: () => setPage("logs") }),
    ),
  );
  c.append(quick);
}

function stat(label, value) {
  return el("div", { class: "panel" },
    el("p", { class: "muted", text: label }),
    el("div", { class: "stat", text: value }),
  );
}

function kv(k, v) {
  return el("div", { class: "kv" }, el("span", { text: k }), el("span", { text: v || "—" }));
}

async function renderConfig() {
  const c = $("content");
  clear(c);
  const d = await api("/api/v1/nginx/config");
  const ta = el("textarea", { spellcheck: false, class: "editor" });
  ta.value = d.content || "";
  const status = el("span", { class: "muted", text: d.path || "" });
  const save = async () => {
    try {
      await api("/api/v1/nginx/config", { method: "PUT", body: JSON.stringify({ content: ta.value }) });
      toast("配置已保存并应用");
      status.textContent = (d.path || "") + " · 已应用";
    } catch (err) { toast(err.message, true); }
  };
  const validate = async () => {
    try {
      await api("/api/v1/nginx/validate", { method: "POST", body: JSON.stringify({ content: ta.value }) });
      toast("配置语法校验通过");
    } catch (err) { toast(err.message, true); }
  };
  c.append(el("div", { class: "panel" },
    el("div", { class: "section-head" },
      el("div", {}, el("h3", { text: "nginx 配置" }), status),
      el("div", { class: "row" },
        el("button", { class: "btn", text: "仅校验", onclick: validate }),
        el("button", { class: "btn primary", text: "保存并应用", onclick: save }),
      ),
    ),
    ta,
    el("p", { class: "muted", text: "直接编辑 /opt/apps/wukong/conf/nginx/wukong.conf；保存时先执行 wukong -t，失败自动回滚。" }),
  ));
}

async function renderSites() {
  const c = $("content");
  clear(c);
  const cfg = (await api("/api/v1/config")).config;
  const sites = cfg.sites || [];
  const head = el("div", { class: "section-head" },
    el("div", { class: "muted", text: `共 ${sites.length} 个站点` }),
    el("div", { class: "row" },
      el("button", { class: "btn", text: "编辑配置", onclick: () => setPage("config") }),
      el("button", { class: "btn primary", text: "应用配置", onclick: applyConfig }),
    ),
  );
  c.append(head);

  if (!sites.length) {
    c.append(el("div", { class: "panel" }, el("p", { class: "muted", text: "暂无站点。" })));
    return;
  }
  const rows = sites.map((s) => el("tr", {},
    el("td", { class: "mono", text: s.id }),
    el("td", { text: s.mode }),
    el("td", { class: "mono", text: s.path || "/" }),
    el("td", { class: "mono", text: (s.upstreams || []).map((u) => u.url).join(", ") }),
    el("td", { text: s.websocket ? "WSS" : "—" }),
    el("td", { text: s.shield_profile || "—" }),
    el("td", {},
      el("div", { class: "row" },
        el("button", { class: "btn ghost small-btn", text: "编辑", onclick: () => siteForm(s) }),
        el("button", { class: "btn danger small-btn", text: "删除", onclick: () => deleteSite(s.id) }),
      ),
    ),
  ));
  c.append(el("div", { class: "table-wrap" }, el("table", {},
    el("thead", {}, el("tr", {},
      el("th", { text: "ID" }), el("th", { text: "模式" }), el("th", { text: "路径" }),
      el("th", { text: "上游" }), el("th", { text: "WS" }), el("th", { text: "防护" }), el("th", { text: "" }),
    )),
    el("tbody", {}, rows),
  )));
}

function siteForm(site) {
  const isEdit = !!site;
  const mode = site ? site.mode : "path";
  const id = el("input", { value: site ? site.id : "" });
  const modeSel = el("select", {}, ...["path", "ip", "host", "alias", "stream", "custom"].map((m) =>
    el("option", { value: m, text: m, selected: m === mode })));
  const path = el("input", { value: site ? (site.path || "/") : "/app/" });
  const upstream = el("input", { value: site && site.upstreams && site.upstreams[0] ? site.upstreams[0].url : "http://127.0.0.1:8080" });
  const hostnames = el("input", { value: site && site.server_names ? site.server_names.join(",") : "" });
  const protocol = el("select", {}, el("option", { value: "tcp", text: "tcp" }), el("option", { value: "udp", text: "udp" }));
  const listenPort = el("input", { type: "number", value: site && site.listen_port ? site.listen_port : "" });
  const ws = el("input", { type: "checkbox", checked: site ? !!site.websocket : true });
  const shield = el("input", { value: site ? (site.shield_profile || "") : "java-strict" });
  const cert = el("input", { value: site ? (site.cert || "/opt/apps/wukong/certs/default") : "/opt/apps/wukong/certs/default" });
  const customFile = el("input", { value: site ? (site.custom_file || "") : "/opt/apps/wukong/conf/nginx/custom/legacy.conf" });
  const apply = el("input", { type: "checkbox", checked: false });

  const form = el("form", {},
    field("站点 ID", id),
    field("模式", modeSel),
    field("路径（path 模式，需以 / 结尾）", path),
    field("上游 URL（stream 模式用 tcp://host:port）", upstream),
    field("内部主机名（host 模式，逗号分隔）", hostnames),
    field("四层协议", protocol),
    field("四层监听端口", listenPort),
    el("label", { class: "inline" }, ws, "启用 WebSocket / WSS"),
    field("防护 profile", shield),
    field("证书目录", cert),
    field("自定义 location 文件（custom 模式）", customFile),
    el("label", { class: "inline" }, apply, "保存后立即应用（reload）"),
    el("div", { class: "row end" },
      el("button", { class: "btn primary", type: "submit", text: isEdit ? "保存" : "创建" }),
    ),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const m = modeSel.value;
    const body = {
      id: id.value.trim(),
      mode: m,
      path: m === "ip" ? "/" : path.value.trim(),
      strip_prefix: m === "path",
      websocket: ws.checked,
      websocket_path: ws.checked ? (m === "ip" ? "/ws/" : path.value.trim().replace(/\/$/, "") + "/ws/") : "",
      tls_profile: site ? (site.tls_profile || "dual") : "dual",
      cert: cert.value.trim(),
      custom_file: customFile.value.trim(),
      shield_profile: shield.value.trim(),
      upstreams: [{ url: upstream.value.trim(), weight: 1 }],
      server_names: hostnames.value.split(",").map((x) => x.trim()).filter(Boolean),
      protocol: protocol.value,
      listen_port: Number(listenPort.value) || 0,
    };
    try {
      await api("/api/v1/sites" + (apply.checked ? "?apply=1" : ""), {
        method: "POST", body: JSON.stringify(body),
      });
      closeModal();
      toast(isEdit ? "站点已保存" : "站点已创建");
      renderSites();
    } catch (err) { toast(err.message, true); }
  });
  openModal(isEdit ? "编辑站点" : "新建站点", form);
}

function field(label, input) { return el("label", {}, label, input); }

async function deleteSite(id) {
  if (!confirm(`删除站点 ${id}？`)) return;
  try {
    await api("/api/v1/sites/" + encodeURIComponent(id), { method: "DELETE" });
    toast("站点已删除");
    renderSites();
  } catch (err) { toast(err.message, true); }
}

async function applyConfig() {
  try {
    await api("/api/v1/config/apply", { method: "POST" });
    toast("配置已应用");
  } catch (err) { toast(err.message, true); }
}

async function renderCerts() {
  const c = $("content");
  clear(c);
  const d = await api("/api/v1/certs");
  const list = d.certs || [];
  const head = el("div", { class: "section-head" },
    el("div", { class: "muted", text: `证书目录：${d.dir}` }),
    el("button", { class: "btn", text: "生成证书包", onclick: certForm }),
  );
  c.append(head);
  if (!list.length) {
    c.append(el("div", { class: "panel" }, el("p", { class: "muted", text: "暂无证书包。" })));
    return;
  }
  const rows = list.map((x) => el("tr", {},
    el("td", { class: "mono", text: x.name }),
    el("td", { text: x.subject }),
    el("td", { class: "mono", text: x.not_after }),
    el("td", { class: "mono", text: x.fingerprint }),
    el("td", {}, el("span", { class: "tag " + (x.expired ? "warn" : "ok"), text: x.expired ? "expired" : "valid" })),
  ));
  c.append(el("div", { class: "table-wrap" }, el("table", {},
    el("thead", {}, el("tr", {},
      el("th", { text: "名称" }), el("th", { text: "Subject" }), el("th", { text: "到期" }),
      el("th", { text: "SHA256" }), el("th", { text: "状态" }),
    )),
    el("tbody", {}, rows),
  )));
}

function certForm() {
  const name = el("input", { value: "default" });
  const ips = el("textarea", { placeholder: "每行一个 IP，例如 10.0.0.5；留空只含回环地址" });
  const days = el("input", { type: "number", value: "825" });
  const cn = el("input", { value: "" });
  const org = el("input", { value: "Wukong" });
  const form = el("form", {},
    field("证书包名称", name),
    field("SAN IP", ips),
    field("有效期（天）", days),
    field("CN（留空使用名称）", cn),
    field("O（组织）", org),
    el("div", { class: "row end" }, el("button", { class: "btn primary", type: "submit", text: "生成" })),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      name: name.value.trim(), days: Number(days.value) || 825,
      ips: ips.value.split(/\s+/).map((x) => x.trim()).filter(Boolean),
      cn: cn.value.trim(), org: org.value.trim(),
    };
    try {
      await api("/api/v1/certs/generate", { method: "POST", body: JSON.stringify(body) });
      closeModal(); toast("证书包已生成"); renderCerts();
    } catch (err) { toast(err.message, true); }
  });
  openModal("生成证书包", form);
}

async function renderShield() {
  const c = $("content");
  clear(c);
  const d = await api("/api/v1/shield");
  const ta = el("textarea", { spellcheck: false });
  ta.value = JSON.stringify(d.rules, null, 2);
  const form = el("div", {},
    el("p", { class: "muted", text: "规则文件 conf/shield/rules.json；保存后可应用 nginx 配置。" }),
    ta,
    el("div", { class: "row end", style: "margin-top:.8rem" },
      el("button", { class: "btn primary", text: "保存并应用", onclick: async () => {
        try {
          await api("/api/v1/shield?apply=1", { method: "PUT", body: ta.value });
          toast("防护规则已保存并应用");
        } catch (err) { toast(err.message, true); }
      } }),
    ),
  );
  c.append(el("div", { class: "panel" }, form));
}

async function renderFirewall() {
  const c = $("content");
  clear(c);
  const d = await api("/api/v1/firewall");
  const cfg = d.config || {};
  c.append(el("div", { class: "panel" },
    el("h3", { text: "策略" }),
    kv("后端", d.backend || "不可用"),
    kv("默认策略", cfg.default_policy),
    kv("放行端口", (cfg.allow_ports || []).join(", ")),
    kv("管理端口", (cfg.management_ports || []).join(", ")),
    kv("允许网段", (cfg.allow_cidrs || []).join(", ")),
  ));
  const pre = el("pre", { text: d.status || d.status_error || "无状态" });
  c.append(el("div", { class: "panel" },
    el("div", { class: "section-head" },
      el("h3", { text: "当前规则" }),
      el("div", { class: "row" },
        el("button", { class: "btn primary", text: "应用（600s 自动回滚）", onclick: firewallApply }),
        el("button", { class: "btn", text: "确认", onclick: () => fwPost("/api/v1/firewall/confirm", "已确认") }),
        el("button", { class: "btn danger", text: "回滚", onclick: () => fwPost("/api/v1/firewall/rollback", "已回滚") }),
      ),
    ),
    pre,
  ));
  const ip = el("input", { placeholder: "10.0.0.5" });
  const ttl = el("input", { type: "number", value: "600" });
  c.append(el("div", { class: "panel" },
    el("h3", { text: "临时放行 / 封禁" }),
    el("div", { class: "row" },
      el("div", { style: "flex:1 1 220px" }, field("IP", ip)),
      el("div", { style: "flex:0 0 140px" }, field("TTL 秒", ttl)),
      el("button", { class: "btn", text: "放行", onclick: () => fwIP("/api/v1/firewall/allow", ip.value, ttl.value) }),
      el("button", { class: "btn danger", text: "封禁", onclick: () => fwIP("/api/v1/firewall/ban", ip.value, ttl.value) }),
    ),
  ));
}

async function firewallApply() {
  try {
    const d = await api("/api/v1/firewall/apply?safe_seconds=600", { method: "POST" });
    toast(`防火墙已应用，${d.safe_seconds}s 内未确认将自动回滚`);
    renderFirewall();
  } catch (err) { toast(err.message, true); }
}

async function fwPost(path, msg) {
  try { await api(path, { method: "POST" }); toast(msg); renderFirewall(); }
  catch (err) { toast(err.message, true); }
}

async function fwIP(path, ip, ttl) {
  try {
    await api(path, { method: "POST", body: JSON.stringify({ ip, ttl: Number(ttl) || 600 }) });
    toast("操作成功");
  } catch (err) { toast(err.message, true); }
}

async function renderKnock() {
  const c = $("content");
  clear(c);
  const d = await api("/api/v1/knock");
  const cfg = d.config || {};
  c.append(el("div", { class: "panel" },
    el("h3", { text: "敲门配置" }),
    kv("状态", cfg.enabled ? "启用" : "禁用"),
    kv("UDP 端口", String(cfg.port || "—")),
    kv("网卡", (cfg.interfaces || []).join(", ")),
    kv("时间窗", String(cfg.window || "—") + "s"),
  ));

  const clients = d.clients || [];
  const rows = clients.map((x) => el("tr", {},
    el("td", { class: "mono", text: x.id }),
    el("td", { text: x.profile }),
    el("td", { text: (x.allow_actions || []).join(", ") }),
    el("td", { class: "mono", text: (x.allow_cidrs || []).join(", ") || "any" }),
    el("td", {}, el("button", { class: "btn danger small-btn", text: "删除", onclick: () => deleteKnockClient(x.id) })),
  ));
  c.append(el("div", { class: "panel" },
    el("div", { class: "section-head" },
      el("h3", { text: "客户端" }),
      el("button", { class: "btn primary", text: "新建客户端", onclick: knockClientForm }),
    ),
    el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {},
        el("th", { text: "ID" }), el("th", { text: "Profile" }), el("th", { text: "动作" }),
        el("th", { text: "来源 CIDR" }), el("th", { text: "" }),
      )),
      el("tbody", {}, rows.length ? rows : [el("tr", {}, el("td", { colspan: "5", class: "muted", text: "暂无客户端" }))]),
    )),
  ));

  const ta = el("textarea", { spellcheck: false });
  ta.value = JSON.stringify(d.actions || {}, null, 2);
  c.append(el("div", { class: "panel" },
    el("div", { class: "section-head" }, el("h3", { text: "动作脚本" })),
    ta,
    el("div", { class: "row end", style: "margin-top:.8rem" },
      el("button", { class: "btn primary", text: "保存动作", onclick: async () => {
        try { await api("/api/v1/knock/actions", { method: "PUT", body: ta.value }); toast("动作已保存"); }
        catch (err) { toast(err.message, true); }
      } }),
    ),
  ));
}

function knockClientForm() {
  const id = el("input", { placeholder: "ops-01" });
  const profile = el("select", {}, el("option", { value: "sm", text: "sm (SM3/SM4)" }), el("option", { value: "standard", text: "standard (SHA256/AES)" }));
  const actions = el("input", { value: "ssh" });
  const cidrs = el("input", { placeholder: "10.0.0.0/8，留空表示任意来源" });
  const form = el("form", {},
    field("客户端 ID", id), field("Profile", profile), field("允许动作（逗号分隔）", actions),
    field("允许来源 CIDR（逗号分隔）", cidrs),
    el("div", { class: "row end" }, el("button", { class: "btn primary", type: "submit", text: "生成密钥" })),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      id: id.value.trim(), profile: profile.value,
      allow_actions: actions.value.split(",").map((x) => x.trim()).filter(Boolean),
      allow_cidrs: cidrs.value.split(",").map((x) => x.trim()).filter(Boolean),
    };
    try {
      const d = await api("/api/v1/knock/clients", { method: "POST", body: JSON.stringify(body) });
      closeModal();
      renderKnock();
      openModal("客户端密钥（只显示一次）", el("div", {},
        el("p", { class: "muted", text: "将以下内容写入服务器 conf/knock/clients.d/" + d.id + ".json，并在客户端执行 wukong-knock init 时使用同一 key。" }),
        el("pre", { text: JSON.stringify({ id: d.id, key: d.key, profile: d.profile, allow_actions: body.allow_actions, allow_cidrs: body.allow_cidrs }, null, 2) }),
      ));
    } catch (err) { toast(err.message, true); }
  });
  openModal("新建敲门客户端", form);
}

async function deleteKnockClient(id) {
  if (!confirm(`删除客户端 ${id}？`)) return;
  try {
    await api("/api/v1/knock/clients/" + encodeURIComponent(id), { method: "DELETE" });
    toast("客户端已删除"); renderKnock();
  } catch (err) { toast(err.message, true); }
}

async function renderLogs() {
  const c = $("content");
  clear(c);
  const type = el("select", {}, ...["audit", "access", "error", "knock"].map((t) =>
    el("option", { value: t, text: t })));
  const pre = el("pre", { text: "加载中…" });
  const load = async () => {
    try {
      const d = await api("/api/v1/logs?type=" + encodeURIComponent(type.value) + "&lines=300");
      pre.textContent = (d.lines || []).join("\n") || "（空）";
    } catch (err) { pre.textContent = err.message; }
  };
  type.addEventListener("change", load);
  c.append(el("div", { class: "panel" },
    el("div", { class: "section-head" },
      el("div", { class: "row" }, type, el("button", { class: "btn", text: "刷新", onclick: load })),
    ),
    pre,
  ));
  await load();
}

function openModal(title, node) {
  $("modal-title").textContent = title;
  const body = $("modal-body");
  clear(body);
  body.append(node);
  $("modal").hidden = false;
}
function closeModal() { $("modal").hidden = true; $("modal-body").textContent = ""; }

document.addEventListener("DOMContentLoaded", () => {
  const token = new URLSearchParams(location.search).get("token");
  if (token) $("setup-token").value = token;
  $("login-form").addEventListener("submit", doLogin);
  $("setup-form").addEventListener("submit", doSetup);
  $("logout").addEventListener("click", logout);
  $("refresh").addEventListener("click", () => setPage(state.page));
  $("modal-close").addEventListener("click", closeModal);
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeModal(); });
  $("nav").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (btn) setPage(btn.dataset.page);
  });
  boot();
});
