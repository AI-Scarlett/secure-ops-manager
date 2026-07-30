"use strict";

const fragmentToken = new URLSearchParams(location.hash.slice(1)).get("token") || "";
if (fragmentToken) sessionStorage.setItem("secureops-session-token", fragmentToken);

const session = {
  token: fragmentToken || sessionStorage.getItem("secureops-session-token") || "",
  config: { kinds: [], sources: [], purposes: [], purpose_kinds: {}, common_project_roots: [], read_only: false },
  snapshot: null,
  editingServer: null,
  scanPlan: null,
  lastScanRequest: null,
  autoScanState: "idle",
};

if (fragmentToken) history.replaceState(null, "", location.pathname + location.search);

const $ = (id) => document.getElementById(id);

function node(tag, options = {}, children = []) {
  const element = document.createElement(tag);
  if (options.className) element.className = options.className;
  if (options.text !== undefined) element.textContent = String(options.text);
  if (options.type) element.type = options.type;
  if (options.value !== undefined) element.value = options.value;
  if (options.title) element.title = options.title;
  if (options.checked !== undefined) element.checked = Boolean(options.checked);
  if (options.disabled !== undefined) element.disabled = Boolean(options.disabled);
  if (options.dataset) Object.assign(element.dataset, options.dataset);
  for (const child of children) if (child) element.append(child);
  return element;
}

function clear(element) {
  while (element.firstChild) element.firstChild.remove();
}

function toast(message, error = false) {
  const element = $("toast");
  element.textContent = message;
  element.className = `toast show${error ? " error" : ""}`;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { element.className = "toast"; }, 3300);
}

async function api(path, options = {}) {
  const headers = {};
  if (session.token) headers["X-SecureOps-Token"] = session.token;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  let payload;
  try { payload = await response.json(); }
  catch { throw new Error(`服务返回了无法解析的响应 (${response.status})`); }
  if (!response.ok || !payload.ok) throw new Error(payload.error || `请求失败 (${response.status})`);
  return payload.data;
}

function lines(value) {
  return String(value || "").split(/\r?\n|,/).map((item) => item.trim()).filter(Boolean);
}

function option(value, label = value) {
  return node("option", { value, text: label });
}

function setSelect(select, values, includeEmpty = false) {
  clear(select);
  if (includeEmpty) select.append(option("", "不指定"));
  for (const value of values) select.append(option(value));
}

const viewMeta = {
  overview: ["运行总览", "检查项目、服务器和发布凭证的关联状态"],
  scan: ["自动匹配", "扫描后直接生成可编辑的项目、服务器和凭证关系清单"],
  assets: ["凭证管理", "管理引用、标签、有效期和文件组织位置"],
  projects: ["项目管理", "把项目、环境、用途、服务器和凭证关联起来"],
  servers: ["服务器管理", "维护公网、内网、Tailscale 地址和 SSH 连接方式"],
};

function switchView(name) {
  document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  document.querySelectorAll(".view").forEach((item) => item.classList.toggle("active", item.id === `view-${name}`));
  $("page-title").textContent = viewMeta[name][0];
  $("page-subtitle").textContent = viewMeta[name][1];
}

function registry() {
  return session.snapshot?.registry || { assets: [], projects: [], servers: [] };
}

function renderOverview() {
  const data = registry();
  const diagnosis = session.snapshot?.diagnosis || { status: "uninitialized", errors: 0, warnings: 0, findings: [] };
  const metrics = $("metrics");
  clear(metrics);
  for (const [label, value] of [
    ["凭证引用", data.assets.length],
    ["项目", data.projects.length],
    ["服务器", data.servers.length],
    ["自动匹配", session.autoScanState === "running" ? "扫描中" : (session.scanPlan?.match_summary?.ready || 0)],
    ["健康告警", diagnosis.errors + diagnosis.warnings],
  ]) {
    metrics.append(node("div", { className: "metric" }, [node("span", { text: label }), node("strong", { text: value })]));
  }
  const health = $("health-pill");
  const status = diagnosis.status || "neutral";
  health.className = `health ${["ok", "warning", "error"].includes(status) ? status : "neutral"}`;
  health.textContent = status === "ok" ? "状态正常" : status === "warning" ? `${diagnosis.warnings} 个告警` : status === "error" ? `${diagnosis.errors} 个错误` : "未初始化";
  $("finding-count").textContent = diagnosis.findings.length;
  const findings = $("findings");
  clear(findings);
  if (!diagnosis.findings.length) {
    findings.className = "empty";
    findings.textContent = session.snapshot?.initialized ? "当前没有发现完整性问题" : "初始化后显示健康检查结果";
  } else {
    findings.className = "";
    for (const item of diagnosis.findings) {
      findings.append(node("div", { className: `finding ${item.severity || "warning"}` }, [
        node("strong", { text: `${item.code} · ${item.target}` }),
        node("span", { text: item.message }),
      ]));
    }
  }
}

function addressText(server, type) {
  return (server.addresses || []).filter((item) => item.type === type).map((item) => item.value).join(", ");
}

function assetStatus(asset) {
  const findings = (session.snapshot?.diagnosis?.findings || []).filter((item) => item.target === asset.id);
  if (findings.some((item) => item.severity === "error")) return "错误";
  if (findings.length) return "告警";
  return "正常";
}

function renderAssets() {
  const assets = registry().assets;
  $("asset-count").textContent = assets.length;
  const target = $("asset-list");
  clear(target);
  if (!assets.length) {
    target.className = "empty";
    target.textContent = "暂无凭证记录，可以先扫描或手动登记引用";
  } else {
    target.className = "table-wrap";
    const table = node("table");
    table.append(node("thead", {}, [node("tr", {}, ["名称", "类型", "引用", "状态", "操作"].map((item) => node("th", { text: item })))]));
    const tbody = node("tbody");
    for (const asset of assets) {
      const label = node("td", {}, [node("strong", { text: asset.label }), node("div", { className: "record-meta", text: (asset.tags || []).join(", ") })]);
      const kind = node("td", {}, [node("span", { className: `kind${asset.secret_bearing ? " secret" : ""}`, text: asset.kind })]);
      const ref = node("td", {}, [node("code", { text: `${asset.ref?.source || "?"} · ${asset.ref?.id || "?"}` })]);
      const status = node("td", { text: assetStatus(asset) });
      const actions = node("td", { className: "row-actions" });
      const edit = node("button", { className: "button small ghost", text: "编辑", type: "button" });
      edit.addEventListener("click", () => editAsset(asset));
      const organize = node("button", { className: "button small ghost", text: "整理副本", type: "button" });
      organize.disabled = asset.ref?.source !== "file" || session.config.read_only;
      organize.addEventListener("click", () => organizeAsset(asset));
      const remove = node("button", { className: "button small danger", text: "删除记录", type: "button" });
      remove.disabled = session.config.read_only;
      remove.addEventListener("click", () => deleteAsset(asset));
      actions.append(edit, organize, remove);
      tbody.append(node("tr", {}, [label, kind, ref, status, actions]));
    }
    table.append(tbody);
    target.append(table);
  }
  renderServerCredentials();
}

function renderServerCredentials() {
  const sshAssets = registry().assets.filter((item) => item.kind === "ssh_private_key");
  const keyPairs = session.scanPlan?.ssh_key_pairs || [];
  const selected = $("server-credential").value;
  clear($("server-credential"));
  $("server-credential").append(option("", "自动发现或使用 SSH Agent"));
  for (const asset of sshAssets) $("server-credential").append(option(`asset:${asset.id}`, `已管理 · ${asset.label}`));
  const registeredPaths = new Set(sshAssets.map((item) => item.ref?.id).filter(Boolean));
  for (const pair of keyPairs) {
    if (registeredPaths.has(pair.private_path)) continue;
    const suffix = pair.status === "paired" ? ` ↔ ${pair.public_path?.split("/").pop() || ".pub"}` : " · 未发现 .pub";
    $("server-credential").append(option(`path:${pair.private_path}`, `自动发现 · ${pair.label}${suffix}`));
  }
  const values = Array.from($("server-credential").options).map((item) => item.value);
  if (selected && values.includes(selected)) {
    $("server-credential").value = selected;
  } else if (!selected && keyPairs.length === 1) {
    $("server-credential").value = `path:${keyPairs[0].private_path}`;
  }
  const chosenPair = keyPairs.find((item) => `path:${item.private_path}` === $("server-credential").value);
  $("server-key-hint").textContent = chosenPair
    ? `${chosenPair.status === "paired" ? "已配对" : "仅私钥"}：${chosenPair.private_path}${chosenPair.public_path ? ` ↔ ${chosenPair.public_path}` : ""}`
    : "页面打开后会自动扫描 ~/.ssh 并配对私钥与 .pub 公钥。";
}

async function editAsset(asset) {
  if (session.config.read_only) return;
  const label = prompt("显示名称", asset.label);
  if (label === null) return;
  const tags = prompt("标签，用逗号分隔", (asset.tags || []).join(","));
  if (tags === null) return;
  try {
    await api(`/api/assets/${encodeURIComponent(asset.id)}`, { method: "PATCH", body: { label, tags: lines(tags) } });
    toast("凭证记录已更新");
    await loadState();
  } catch (error) { toast(error.message, true); }
}

async function organizeAsset(asset) {
  const destination = prompt("复制到哪个受控目录？留空使用初始化时设置的整理目录", "");
  if (destination === null) return;
  if (!confirm("将复制并校验文件，原文件会保留。继续吗？")) return;
  try {
    const result = await api("/api/organize", { method: "POST", body: { asset_id: asset.id, destination, confirm: true } });
    toast(`已复制到 ${result.organized_copy}`);
    await loadState();
  } catch (error) { toast(error.message, true); }
}

async function deleteAsset(asset) {
  if (!confirm(`只删除“${asset.label}”的管理记录，不删除真实文件。继续吗？`)) return;
  try {
    await api(`/api/assets/${encodeURIComponent(asset.id)}`, { method: "DELETE" });
  } catch (error) {
    if (!String(error.message).includes("referenced") || !confirm("该凭证仍被项目或服务器引用。是否解除关联并删除记录？")) {
      toast(error.message, true); return;
    }
    try { await api(`/api/assets/${encodeURIComponent(asset.id)}?force=1`, { method: "DELETE" }); }
    catch (forcedError) { toast(forcedError.message, true); return; }
  }
  toast("凭证管理记录已删除，真实文件未变更");
  await loadState();
}

function renderProjects() {
  const projects = registry().projects;
  const target = $("project-list");
  clear(target);
  if (!projects.length) {
    target.className = "card-list empty";
    target.textContent = "暂无项目记录";
    return;
  }
  target.className = "card-list";
  for (const project of projects) {
    const card = node("article", { className: "record-card" });
    const actions = node("div", { className: "row-actions" });
    const edit = node("button", { className: "button small ghost", text: "编辑", type: "button" });
    edit.disabled = session.config.read_only;
    edit.addEventListener("click", () => {
      $("project-id").value = project.id;
      $("project-name").value = project.name || "";
      $("project-paths").value = (project.paths || []).join("\n");
      $("project-repos").value = (project.repositories || []).join("\n");
      $("project-form").scrollIntoView({ behavior: "smooth" });
    });
    const remove = node("button", { className: "button small danger", text: "删除项目记录", type: "button" });
    remove.disabled = session.config.read_only;
    remove.addEventListener("click", () => deleteProject(project));
    actions.append(edit, remove);
    card.append(node("div", { className: "record-head" }, [
      node("div", {}, [node("h3", { text: project.name || project.id }), node("code", { text: project.id })]),
      actions,
    ]));
    card.append(node("div", { className: "record-meta" }, [
      node("span", { text: `路径 ${(project.paths || []).length}` }),
      node("span", { text: `仓库 ${(project.repositories || []).length}` }),
      node("span", { text: `服务器 ${(project.server_ids || []).length}` }),
    ]));
    const bindingList = node("div", { className: "binding-list" });
    for (const binding of project.bindings || []) {
      const unbind = node("button", { className: "button small text", text: "解除", type: "button" });
      unbind.disabled = session.config.read_only;
      unbind.addEventListener("click", () => unbindProject(project, binding));
      const asset = registry().assets.find((item) => item.id === binding.asset_id);
      bindingList.append(node("div", { className: "binding-row" }, [
        node("span", { text: `${binding.environment} / ${binding.purpose} → ${asset?.label || binding.asset_id}` }),
        unbind,
      ]));
    }
    if (!(project.bindings || []).length) bindingList.append(node("div", { className: "empty", text: "尚未绑定凭证" }));
    card.append(bindingList);

    const form = node("form", { className: "binding" });
    const environment = node("input", { value: "production" });
    const purpose = node("select");
    for (const value of session.config.purposes) purpose.append(option(value));
    const assetSelect = node("select");
    for (const asset of registry().assets) assetSelect.append(option(asset.id, `${asset.label} · ${asset.kind}`));
    const submit = node("button", { className: "button small primary", text: "绑定/替换", type: "submit" });
    submit.disabled = session.config.read_only || !registry().assets.length;
    for (const [labelText, control] of [["环境", environment], ["用途", purpose], ["凭证", assetSelect]]) {
      form.append(node("label", { text: labelText }, [control]));
    }
    form.append(submit);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await api(`/api/projects/${encodeURIComponent(project.id)}/bindings`, { method: "POST", body: { environment: environment.value, purpose: purpose.value, asset_id: assetSelect.value, replace: true } });
        toast("项目凭证关联已保存"); await loadState();
      } catch (error) { toast(error.message, true); }
    });
    card.append(form);
    target.append(card);
  }
}

async function unbindProject(project, binding) {
  if (!confirm(`解除 ${binding.environment}/${binding.purpose} 关联？`)) return;
  const query = new URLSearchParams({ environment: binding.environment, purpose: binding.purpose });
  try {
    await api(`/api/projects/${encodeURIComponent(project.id)}/bindings?${query}`, { method: "DELETE" });
    toast("关联已解除"); await loadState();
  } catch (error) { toast(error.message, true); }
}

async function deleteProject(project) {
  if (!confirm(`删除项目“${project.name || project.id}”的管理记录？不会删除项目目录。`)) return;
  try {
    await api(`/api/projects/${encodeURIComponent(project.id)}`, { method: "DELETE" });
  } catch (error) {
    if (!String(error.message).includes("linked") || !confirm("项目仍关联服务器，是否先解除关联？")) { toast(error.message, true); return; }
    try { await api(`/api/projects/${encodeURIComponent(project.id)}?force=1`, { method: "DELETE" }); }
    catch (forcedError) { toast(forcedError.message, true); return; }
  }
  toast("项目管理记录已删除"); await loadState();
}

function renderServers() {
  const servers = registry().servers;
  const target = $("server-list");
  clear(target);
  if (!servers.length) {
    target.className = "card-list empty";
    target.textContent = "暂无服务器记录";
    return;
  }
  target.className = "card-list";
  for (const server of servers) {
    const card = node("article", { className: "record-card" });
    const actions = node("div", { className: "row-actions" });
    const preview = node("button", { className: "button small ghost", text: "预览连接命令", type: "button" });
    preview.addEventListener("click", () => previewServer(server));
    const edit = node("button", { className: "button small ghost", text: "编辑", type: "button" });
    edit.disabled = session.config.read_only;
    edit.addEventListener("click", () => editServer(server));
    const remove = node("button", { className: "button small danger", text: "删除记录", type: "button" });
    remove.disabled = session.config.read_only;
    remove.addEventListener("click", () => deleteServer(server));
    actions.append(preview, edit, remove);
    card.append(node("div", { className: "record-head" }, [
      node("div", {}, [node("h3", { text: server.name || server.id }), node("code", { text: server.id })]),
      actions,
    ]));
    const ssh = server.ssh || {};
    const method = ssh.connection_method || (ssh.config_alias ? "ssh-config" : "ssh");
    const methodLabel = method === "tailscale-ssh" ? "Tailscale SSH" : method === "ssh-config" ? "SSH Config" : "SSH 密钥";
    card.append(node("div", { className: "record-meta" }, [
      node("span", { text: methodLabel }),
      node("span", { text: `首选 ${server.preferred_host || "未设置"}` }),
      node("span", { text: method === "tailscale-ssh" ? "身份由 Tailscale 管理" : `SSH ${ssh.config_alias || `${ssh.user || "?"}@${server.preferred_host || "?"}:${ssh.port || 22}`}` }),
      node("span", { text: `公网 ${addressText(server, "public") || "—"}` }),
      node("span", { text: `内网 ${addressText(server, "private") || "—"}` }),
      node("span", { text: `Tailscale ${addressText(server, "overlay") || "—"}` }),
    ]));
    target.append(card);
  }
}

async function previewServer(server) {
  try {
    const result = await api(`/api/servers/${encodeURIComponent(server.id)}/command`);
    if (navigator.clipboard) await navigator.clipboard.writeText(result.shell);
    toast(`SSH 命令已复制：${result.shell}`);
  } catch (error) { toast(error.message, true); }
}

function editServer(server) {
  session.editingServer = server.id;
  $("server-form-title").textContent = `编辑服务器 · ${server.name || server.id}`;
  $("server-form-reset").classList.remove("hidden");
  $("server-id").value = server.id;
  $("server-id").disabled = true;
  $("server-name").value = server.name || "";
  const method = server.ssh?.connection_method || (server.ssh?.config_alias ? "ssh-config" : "ssh");
  $("server-method").value = method;
  updateServerMethodFields();
  $("server-host").value = server.preferred_host || "";
  $("server-tailscale").value = method === "tailscale-ssh" ? (addressText(server, "overlay").split(",")[0].trim() || server.preferred_host || "") : "";
  $("server-alias").value = server.ssh?.config_alias || "";
  $("server-user").value = server.ssh?.user || "";
  $("server-port").value = server.ssh?.port || 22;
  $("server-public").value = addressText(server, "public");
  $("server-private").value = addressText(server, "private");
  $("server-overlay").value = addressText(server, "overlay");
  $("server-credential").value = server.ssh?.credential_id ? `asset:${server.ssh.credential_id}` : "";
  $("server-projects").value = (server.project_ids || []).join(",");
  const deployment = (server.deployments || [])[0] || {};
  $("server-environment").value = deployment.environment || "production";
  $("server-root").value = deployment.remote_root || "";
  $("server-service").value = deployment.service || "";
  $("server-health").value = deployment.health_url || "";
  $("server-form").scrollIntoView({ behavior: "smooth" });
}

function resetServerForm() {
  session.editingServer = null;
  $("server-form").reset();
  $("server-port").value = 22;
  $("server-environment").value = "production";
  $("server-method").value = "tailscale-ssh";
  $("server-id").disabled = false;
  $("server-form-title").textContent = "新增服务器";
  $("server-form-reset").classList.add("hidden");
  updateServerMethodFields();
  renderServerCredentials();
}

function updateServerMethodFields() {
  const method = $("server-method").value;
  $("server-fields-tailscale").classList.toggle("hidden", method !== "tailscale-ssh");
  $("server-fields-ssh").classList.toggle("hidden", method !== "ssh");
  $("server-fields-config").classList.toggle("hidden", method !== "ssh-config");
  $("server-tailscale").required = method === "tailscale-ssh";
  $("server-host").required = method === "ssh";
  $("server-user").required = method === "ssh";
  $("server-alias").required = method === "ssh-config";
}

async function deleteServer(server) {
  if (!confirm(`删除“${server.name || server.id}”的本地管理记录？不会操作远端服务器。`)) return;
  try {
    await api(`/api/servers/${encodeURIComponent(server.id)}`, { method: "DELETE" });
    toast("服务器管理记录已删除，远端未变更"); await loadState();
  } catch (error) { toast(error.message, true); }
}

function renderAll() {
  const initialized = Boolean(session.snapshot?.initialized);
  $("init-banner").classList.toggle("hidden", initialized || session.config.read_only);
  renderOverview();
  renderAssets();
  renderProjects();
  renderServers();
}

async function loadState() {
  session.snapshot = await api("/api/state");
  renderAll();
}

async function bootstrap() {
  try {
    session.config = await api("/api/config");
    setSelect($("asset-kind"), session.config.kinds);
    setSelect($("asset-source"), session.config.sources);
    if (!$("project-roots").value.trim()) {
      $("project-roots").value = (session.config.common_project_roots || []).join("\n");
    }
    $("mode-pill").textContent = session.config.read_only ? "只读模式" : "本地管理模式";
    document.querySelectorAll("form button[type=submit]").forEach((button) => { if (session.config.read_only && button.closest("#scan-form") === null) button.disabled = true; });
    await loadState();
    updateServerMethodFields();
    runCredentialScan(true).catch((error) => {
      session.autoScanState = "error";
      renderOverview();
      toast(`自动发现失败：${error.message}`, true);
    });
  } catch (error) {
    toast(error.message, true);
    $("health-pill").textContent = "连接失败";
    $("health-pill").className = "health error";
  }
}

document.querySelectorAll(".nav-item").forEach((button) => button.addEventListener("click", () => switchView(button.dataset.view)));
$("refresh-button").addEventListener("click", () => loadState().then(() => toast("状态已刷新")).catch((error) => toast(error.message, true)));
$("server-form-reset").addEventListener("click", resetServerForm);
$("server-method").addEventListener("change", updateServerMethodFields);
$("server-credential").addEventListener("change", renderServerCredentials);

$("init-button").addEventListener("click", async () => {
  try { await api("/api/init", { method: "POST", body: {} }); toast("管理注册表已初始化"); await loadState(); }
  catch (error) { toast(error.message, true); }
});

const matchStatusText = {
  ready: "可直接应用",
  review: "需要确认",
  conflict: "存在冲突",
  unmatched: "未匹配",
  applied: "已应用",
};

function compatiblePurposes(match) {
  const kind = match.candidate?.kind;
  return session.config.purposes.filter((purpose) => (session.config.purpose_kinds[purpose] || []).includes(kind));
}

function matchCanApply(match) {
  if (match.status === "applied") return false;
  if (match.target_type === "server") return Boolean(match.server?.id && match.server?.config_alias);
  return Boolean(match.project?.id && match.purpose);
}

function updateMatchSelection() {
  const matches = session.scanPlan?.matches || [];
  let selected = 0;
  for (const match of matches) {
    if (!match._checkbox) continue;
    match._checkbox.disabled = session.config.read_only || !matchCanApply(match);
    if (match._checkbox.disabled) match._checkbox.checked = false;
    if (match._checkbox.checked) selected += 1;
  }
  const button = $("apply-matches");
  button.disabled = session.config.read_only || selected === 0;
  button.textContent = selected ? `应用所选 (${selected})` : "应用所选";
}

function renderMatchPlan(result) {
  session.scanPlan = result;
  renderServerCredentials();
  renderOverview();
  const matches = result.matches || [];
  const projects = result.projects || [];
  const summary = {
    ready: matches.filter((item) => item.status === "ready").length,
    conflicts: matches.filter((item) => item.status === "conflict").length,
    unmatched: matches.filter((item) => item.status === "unmatched").length,
  };
  const agentReviewCount = result.agent_review?.match_ids?.length || 0;
  $("scan-count").textContent = matches.length;
  const inventoryNote = result.project_inventory_source === "foreground-cache" ? "；项目来自安装时的只读安全索引" : "";
  $("scan-summary").textContent = `发现 ${result.count || 0} 个凭证、${projects.length} 个项目；可直接应用 ${summary.ready || 0}，冲突 ${summary.conflicts || 0}，未匹配 ${summary.unmatched || 0}，需 Agent 复核 ${agentReviewCount}${inventoryNote}`;
  $("copy-agent-review").classList.toggle("hidden", !result.agent_review?.required);
  $("select-high-matches").classList.toggle("hidden", !matches.length || session.config.read_only);
  $("apply-matches").classList.toggle("hidden", !matches.length || session.config.read_only);
  const target = $("scan-results");
  clear(target);
  if (!result.candidates?.length) {
    target.className = "empty";
    target.textContent = "没有发现候选凭证";
    updateMatchSelection();
    return;
  }
  if (!matches.length) {
    target.className = "empty";
    target.textContent = "发现了凭证，但当前没有可用的匹配规则";
    updateMatchSelection();
    return;
  }
  target.className = "table-wrap";
  const table = node("table", { className: "match-table" });
  table.append(node("thead", {}, [node("tr", {}, ["选", "凭证", "自动目标", "用途 / 环境", "置信度", "证据与问题"].map((item) => node("th", { text: item })))]));
  const tbody = node("tbody");
  for (const match of matches) {
    const checkbox = node("input", { type: "checkbox", checked: Boolean(match.selected) });
    checkbox.setAttribute("aria-label", `选择 ${match.candidate?.label || match.id}`);
    match._checkbox = checkbox;
    checkbox.addEventListener("change", updateMatchSelection);

    const candidateCell = node("td", {}, [
      node("strong", { text: match.candidate?.label || "未命名凭证" }),
      node("div", { className: "record-meta" }, [node("span", { className: `kind${match.candidate?.secret_bearing ? " secret" : ""}`, text: match.candidate?.kind || "unknown" })]),
      node("code", { text: match.candidate?.ref?.id || "" }),
    ]);

    const targetCell = node("td", { className: "match-control" });
    const purposeCell = node("td", { className: "match-control" });
    if (match.target_type === "server") {
      targetCell.append(node("strong", { text: match.server?.name || match.server?.id || "服务器" }), node("code", { text: match.server?.config_alias || "" }));
      purposeCell.append(node("span", { text: "SSH IdentityFile" }));
    } else {
      const projectSelect = node("select");
      projectSelect.setAttribute("aria-label", `目标项目 ${match.candidate?.label || "凭证"}`);
      projectSelect.append(option("", "未匹配项目"));
      for (const project of projects) projectSelect.append(option(project.id, project.name || project.id));
      projectSelect.value = match.project?.id || "";
      const purposeSelect = node("select");
      purposeSelect.setAttribute("aria-label", `用途 ${match.candidate?.label || "凭证"}`);
      const allowedPurposes = compatiblePurposes(match);
      if (!allowedPurposes.length) purposeSelect.append(option("", "无兼容用途"));
      for (const purpose of allowedPurposes) purposeSelect.append(option(purpose));
      purposeSelect.value = allowedPurposes.includes(match.purpose) ? match.purpose : (allowedPurposes[0] || "");
      match.purpose = purposeSelect.value || null;
      const environment = node("input", { value: match.environment || "production" });
      environment.setAttribute("aria-label", `环境 ${match.candidate?.label || "凭证"}`);
      projectSelect.addEventListener("change", () => {
        match.project = projects.find((project) => project.id === projectSelect.value) || null;
        updateMatchSelection();
      });
      purposeSelect.addEventListener("change", () => { match.purpose = purposeSelect.value || null; updateMatchSelection(); });
      environment.addEventListener("input", () => { match.environment = environment.value.trim() || "production"; });
      targetCell.append(projectSelect);
      purposeCell.append(purposeSelect, environment);
    }

    const confidence = node("td", {}, [
      node("span", { className: `match-status ${match.status}`, text: matchStatusText[match.status] || match.status }),
      node("div", { className: "match-score", text: `${match.confidence || "low"} · ${match.score || 0}` }),
    ]);
    if (match.status === "conflict") {
      const replace = node("input", { type: "checkbox", checked: Boolean(match.replace) });
      replace.addEventListener("change", () => { match.replace = replace.checked; });
      confidence.append(node("label", { className: "replace-check", text: "允许替换" }, [replace]));
    }

    const evidence = node("td", { className: "match-evidence" });
    for (const reason of match.reasons || []) evidence.append(node("div", { className: "reason", text: reason }));
    for (const issue of match.issues || []) evidence.append(node("div", { className: "issue", text: issue }));
    if (!(match.reasons || []).length && !(match.issues || []).length) evidence.append(node("span", { text: "—" }));
    tbody.append(node("tr", {}, [node("td", {}, [checkbox]), candidateCell, targetCell, purposeCell, confidence, evidence]));
  }
  table.append(tbody);
  target.append(table);
  updateMatchSelection();
}

async function runCredentialScan(automatic = false) {
  session.autoScanState = "running";
  renderOverview();
  $("scan-results").className = "empty";
  $("scan-results").textContent = automatic ? "页面已自动开始发现凭证、项目和服务器关系…" : "正在扫描并计算关系…";
  const roots = lines($("scan-roots").value);
  session.lastScanRequest = {
    roots,
    only_roots: roots.length > 0,
    project_roots: lines($("project-roots").value),
    max_depth: Number($("scan-depth").value || 6),
    include_stores: $("scan-stores").checked,
  };
  const result = await api("/api/scan", { method: "POST", body: session.lastScanRequest });
  session.autoScanState = "ready";
  renderMatchPlan(result);
}

$("scan-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await runCredentialScan(); }
  catch (error) { session.autoScanState = "error"; renderOverview(); $("scan-results").textContent = error.message; toast(error.message, true); }
});

$("select-high-matches").addEventListener("click", () => {
  for (const match of session.scanPlan?.matches || []) {
    if (match._checkbox) match._checkbox.checked = match.status === "ready" && match.confidence === "high" && matchCanApply(match);
  }
  updateMatchSelection();
});

$("copy-agent-review").addEventListener("click", async () => {
  const packet = session.scanPlan?.agent_review;
  if (!packet?.required) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(packet, null, 2));
    toast("已复制脱敏 Agent 分析包，可交给 Codex 或其他 Agent 继续分析");
  } catch {
    toast("浏览器未允许剪贴板访问，请在 CLI 扫描结果中取用 agent_review", true);
  }
});

$("apply-matches").addEventListener("click", async () => {
  const selected = (session.scanPlan?.matches || []).filter((match) => match._checkbox?.checked);
  if (!selected.length) return;
  const payload = selected.map((match) => ({
    id: match.id,
    target_type: match.target_type,
    candidate: match.candidate,
    project: match.project,
    server: match.server,
    environment: match.environment || "production",
    purpose: match.purpose,
    replace: Boolean(match.replace),
  }));
  $("apply-matches").disabled = true;
  try {
    const result = await api("/api/matches/apply", { method: "POST", body: { matches: payload } });
    const appliedIds = new Set((result.applied || []).map((item) => item.match_id));
    const failedById = new Map((result.failed || []).map((item) => [item.match_id, item.error]));
    for (const match of session.scanPlan.matches) {
      if (appliedIds.has(match.id)) { match.status = "applied"; match.selected = false; }
      if (failedById.has(match.id)) {
        match.status = "conflict";
        match.selected = false;
        match.issues = [...(match.issues || []), failedById.get(match.id)];
      }
    }
    toast(`已应用 ${result.applied.length} 条关系${result.failed.length ? `，${result.failed.length} 条需处理` : ""}`, Boolean(result.failed.length));
    await loadState();
    renderMatchPlan(session.scanPlan);
  } catch (error) { toast(error.message, true); updateMatchSelection(); }
});

$("asset-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/assets", { method: "POST", body: { kind: $("asset-kind").value, source: $("asset-source").value, locator: $("asset-locator").value.trim(), label: $("asset-label").value.trim(), tags: lines($("asset-tags").value) } });
    event.target.reset(); toast("凭证引用已登记"); await loadState();
  } catch (error) { toast(error.message, true); }
});

$("project-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/projects", { method: "POST", body: { id: $("project-id").value.trim(), name: $("project-name").value.trim(), paths: lines($("project-paths").value), repositories: lines($("project-repos").value) } });
    event.target.reset(); toast("项目已保存"); await loadState();
  } catch (error) { toast(error.message, true); }
});

$("server-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const connectionMethod = $("server-method").value;
  const credentialValue = $("server-credential").value;
  const body = {
    id: $("server-id").value.trim(), name: $("server-name").value.trim(),
    connection_method: connectionMethod,
    tailscale_ip: connectionMethod === "tailscale-ssh" ? $("server-tailscale").value.trim() : "",
    host: connectionMethod === "ssh" ? $("server-host").value.trim() : "",
    config_alias: connectionMethod === "ssh-config" ? $("server-alias").value.trim() : "",
    user: connectionMethod === "ssh" ? $("server-user").value.trim() : "",
    port: Number($("server-port").value || 22),
    public_ips: lines($("server-public").value), private_ips: lines($("server-private").value), overlay_ips: lines($("server-overlay").value),
    credential_id: credentialValue.startsWith("asset:") ? credentialValue.slice(6) : "",
    credential_path: credentialValue.startsWith("path:") ? credentialValue.slice(5) : "",
    project_ids: lines($("server-projects").value),
    environment: $("server-environment").value.trim(), remote_root: $("server-root").value.trim(),
    service: $("server-service").value.trim(), health_url: $("server-health").value.trim(),
    replace: Boolean(session.editingServer),
  };
  try {
    await api("/api/servers", { method: "POST", body });
    resetServerForm(); toast("服务器记录已保存"); await loadState();
  } catch (error) { toast(error.message, true); }
});

bootstrap();
