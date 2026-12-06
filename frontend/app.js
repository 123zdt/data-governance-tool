import { byId, node } from "./dom.js";
import { loadRules } from "./rules.js";
import { openRecords } from "./records.js";

const form = byId("import-form");
const source = byId("source");
const file = byId("file");
const profiles = new Map();
let uploadLimitMiB;
let reports = [];
let reportsLoaded = false;
let page = 1;
let previewRequest;
const pageSize = 8;
const formatNumber = new Intl.NumberFormat("zh-CN");
const requiredColumns = { tq: "事件ID", tianqiong2: "事件ID", isop_work_order: "id", huawei_ecs: "ecsIp",
  huawei_domain: "HostName", private_ecs: "ecsIp", internal_host: "ip", scanner: "漏洞标识" };
const summaries = {
  published: "直接发布",
  published_with_warning: "带警告发布",
  isolated: "隔离",
  duplicate: "重复",
};
const standardNames = {
  告警: "standard_alerts.jsonl",
  工单: "standard_work_orders.jsonl",
  资产: "standard_assets.jsonl",
  漏洞: "standard_findings.jsonl",
};

async function request(url, options) {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "请求失败");
  return data;
}

function updateInput() {
  const ext = profiles.get(source.value)?.extension;
  file.accept = ext || "";
  byId("encoding-options").hidden = ext !== ".csv";
  byId("sheet-options").hidden = ext !== ".xlsx";
  byId("file-hint").textContent = [ext, uploadLimitMiB && `单个文件最多 ${uploadLimitMiB} MiB`].filter(Boolean).join(" · ");
  byId("required-column").textContent = ext ? "必需表头：" + requiredColumns[source.value] : "";
}

function artifactUrl(report, filename) {
  return "/api/batches/" + report.batch_id + "/" + filename;
}

function showDetails(report) {
  previewRequest?.abort();
  const finished = report.status === "completed";
  const profile = profiles.get(report.source);
  byId("details").hidden = false;
  byId("detail-file").textContent = report.filename + " · " + report.batch_id;
  byId("preview-status").textContent = "";
  byId("preview-table").hidden = true;
  byId("preview-controls").hidden = !finished || !profile;
  byId("preview-standard").onclick = () => preview(report, standardNames[profile.type], false);
  byId("preview-issues").onclick = () => preview(report, "issues.jsonl", true);
  const state = byId("detail-state");
  state.textContent = finished ? "已完成" : "已暂停";
  state.className = finished ? "pill" : "pill paused";
  const metrics = byId("metrics");
  metrics.replaceChildren();
  if (finished) {
    const totals = [["读取", report.records_read], ...Object.entries(summaries).map(([key, label]) => [label, report.counts[key] || 0])];
    for (const [label, value] of totals) {
      const tile = node("div", "");
      tile.append(node("dt", label), node("dd", String(value)));
      metrics.append(tile);
    }
  }
  byId("detail-message").textContent = finished ? "" : [report.rule, report.reason].filter(Boolean).join(" · ");
  renderStorage(report);
  const diagnostics = byId("diagnostics");
  diagnostics.replaceChildren();
  const lines = [
    ["新增来源列", report.new_columns],
    ["缺少的映射列", report.absent_columns],
    ["命中的质量规则", Object.entries(report.issue_counts || {}).map(([rule, count]) => rule + " × " + count)],
  ];
  for (const [label, values] of lines) {
    if (values?.length) diagnostics.append(node("p", label + " · " + values.join("、"), "hint"));
  }
  const downloads = byId("downloads");
  downloads.replaceChildren();
  const files = [["report.json", "下载批次报告"]];
  if (profile) {
    files.push(["original" + profile.extension, "下载原始文件"]);
    if (finished) files.push([standardNames[profile.type], "下载标准数据"], ["issues.jsonl", "下载异常明细"]);
  }
  for (const [filename, label] of files) {
    const link = node("a", label);
    link.href = artifactUrl(report, filename);
    downloads.append(link);
  }
  byId("detail-title").focus();
}

function renderStorage(report) {
  const labels = { pending: "待入库", completed: "已入库", failed: "入库失败", unavailable: "暂无法查询入库状态" };
  const status = byId("storage-status");
  const retry = byId("storage-retry");
  byId("storage-panel").hidden = !report.storage_status;
  status.textContent = labels[report.storage_status] || "";
  retry.hidden = report.storage_status === "completed";
  retry.disabled = false;
  retry.onclick = async () => {
    retry.disabled = true;
    status.textContent = "正在写入数据库…";
    try {
      const stored = await request("/api/batches/" + report.batch_id + "/storage", {
        method: "POST", headers: { "X-Governance-Upload": "1" },
      });
      reports = reports.map((row) => row.batch_id === stored.batch_id ? stored : row);
      if (window.location.hash === "#/batches/" + report.batch_id) renderStorage(stored);
    } catch (error) {
      if (window.location.hash === "#/batches/" + report.batch_id) {
        status.textContent = error.message;
        retry.disabled = false;
      }
    }
  };
}

async function preview(report, filename, issues) {
  previewRequest?.abort();
  const controller = new AbortController();
  previewRequest = controller;
  const status = byId("preview-status");
  const table = byId("preview-table");
  table.hidden = true;
  status.textContent = "正在加载预览…";
  try {
    const response = await fetch(artifactUrl(report, filename), { signal: controller.signal });
    if (!response.ok) throw new Error("无法读取预览文件");
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    const rows = [];
    let buffer = "";
    try {
      while (rows.length < 20) {
        const { value, done } = await reader.read();
        if (done) {
          if (buffer.trim()) rows.push(JSON.parse(buffer));
          break;
        }
        const lines = (buffer + value).split("\n");
        buffer = lines.pop();
        for (const line of lines) {
          if (line.trim()) rows.push(JSON.parse(line));
          if (rows.length === 20) break;
        }
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
    if (controller.signal.aborted) return;
    const keys = issues ? [] : [...new Set(rows.flatMap((row) => Object.keys(row.data || {})))];
    const headings = issues ? ["原始位置", "处理结果", "命中规则及原因"] : ["处理结果", ...keys];
    const labels = { ...summaries, duplicate: "重复" };
    const head = document.createElement("thead");
    const header = document.createElement("tr");
    headings.forEach((name) => { const cell = node("th", name); cell.scope = "col"; header.append(cell); });
    head.append(header);
    const body = document.createElement("tbody");
    for (const row of rows) {
      const tr = document.createElement("tr");
      const ref = row.original_record || {};
      const values = issues
        ? [ref.sheet ? ref.sheet + " · 第 " + ref.row + " 行" : "CSV 第 " + (ref.csv_record ?? "—") + " 条",
          labels[row.disposition], row.issues.map((i) => [i.rule, i.field, i.reason].filter(Boolean).join(" · ")).join("\n")]
        : [labels[row.metadata?.disposition], ...keys.map((key) => row.data?.[key])];
      for (const item of values) {
        const text = item == null ? "—" : typeof item === "object" ? JSON.stringify(item) : String(item);
        tr.append(node("td", text.length > 240 ? text.slice(0, 240) + "…" : text));
      }
      body.append(tr);
    }
    table.replaceChildren(head, body);
    table.hidden = !rows.length;
    status.textContent = rows.length ? `显示前 ${rows.length} 条，完整内容见下载文件。` : "该文件没有记录。";
  } catch (error) {
    if (!controller.signal.aborted) status.textContent = error.message;
  }
}

function renderHistory() {
  const search = byId("search").value.trim().toLowerCase();
  const category = byId("category-filter").value;
  const statusFilter = byId("status-filter").value;
  const filtered = reports.filter((r) => (!category || profiles.get(r.source)?.type === category)
    && (!statusFilter || r.status === statusFilter)
    && (!search || r.filename.toLowerCase().includes(search) || r.batch_id.includes(search)));
  const last = Math.max(1, Math.ceil(filtered.length / pageSize));
  page = Math.min(page, last);
  const table = byId("batches");
  const body = table.querySelector("tbody");
  body.replaceChildren();
  for (const report of filtered.slice((page - 1) * pageSize, page * pageSize)) {
    const row = node("tr", "");
    const name = node("td", "");
    const button = node("button", report.filename, "file-button");
    button.type = "button";
    button.addEventListener("click", () => { window.location.hash = "/batches/" + report.batch_id; });
    name.append(button);
    const status = node("td", "");
    const finished = report.status === "completed";
    status.append(node("span", finished ? "已完成" : "已暂停", finished ? "pill" : "pill paused"));
    row.append(name, node("td", profiles.get(report.source)?.label || report.source), status,
      node("td", report.records_read == null ? "—" : formatNumber.format(report.records_read)));
    body.append(row);
  }
  table.hidden = !filtered.length;
  byId("history-status").textContent = filtered.length ? "" : reports.length ? "没有符合筛选条件的批次" : "暂无治理批次";
  byId("pagination").hidden = !filtered.length;
  byId("page-count").textContent = `第 ${page} / ${last} 页，共 ${filtered.length} 批`;
  byId("previous").disabled = page <= 1;
  byId("next").disabled = page >= last;
}

async function loadHistory() {
  reports = await request("/api/batches");
  reportsLoaded = true;
  const sum = (select) => reports.reduce((total, report) => total + select(report), 0);
  const totals = [
    ["治理批次", reports.length], ["累计读取", sum((r) => r.records_read ?? 0)],
    ["已发布记录", sum((r) => (r.counts?.published ?? 0) + (r.counts?.published_with_warning ?? 0))],
    ["隔离记录", sum((r) => r.counts?.isolated ?? 0)],
  ];
  byId("overview-metrics").replaceChildren(...totals.map(([name, count]) => {
    const tile = node("div", "");
    tile.append(node("dt", name), node("dd", formatNumber.format(count)));
    return tile;
  }));
  renderHistory();
  byId("overview-status").textContent = "";
  if (window.location.hash.startsWith("#/batches/")) routePage();
}

byId("search").addEventListener("input", () => { page = 1; renderHistory(); });
for (const id of ["category-filter", "status-filter"]) {
  byId(id).addEventListener("change", () => { page = 1; renderHistory(); });
}
byId("previous").addEventListener("click", () => { page--; renderHistory(); });
byId("next").addEventListener("click", () => { page++; renderHistory(); });
file.addEventListener("change", () => {
  byId("file-label").textContent = file.files[0]?.name || "点击选择或拖入文件";
});
const dropZone = byId("drop-zone");
dropZone.addEventListener("dragover", (event) => { event.preventDefault(); dropZone.classList.add("dragging"); });
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropZone.classList.remove("dragging");
  if (event.dataTransfer.files.length !== 1) {
    byId("form-status").textContent = "请一次拖入一个文件。";
    return;
  }
  file.files = event.dataTransfer.files;
  file.dispatchEvent(new Event("change"));
});

source.addEventListener("change", updateInput);
byId("refresh").addEventListener("click", () => loadHistory().catch((error) => {
  byId("history-status").textContent = error.message;
}));
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const status = byId("form-status");
  const input = file.files[0];
  const profile = profiles.get(source.value);
  if (!input || !profile || !input.name.toLowerCase().endsWith(profile.extension)) {
    status.textContent = "请选择与数据来源匹配的文件格式。";
    return;
  }
  if (!input.size || input.size > uploadLimitMiB * 1024 * 1024) {
    status.textContent = `请选择非空且不超过 ${uploadLimitMiB} MiB 的文件。`;
    return;
  }
  const params = new URLSearchParams({ source: source.value, filename: input.name });
  if (profile.extension === ".csv") params.set("encoding", byId("encoding").value);
  if (profile.extension === ".xlsx" && byId("sheet").value.trim()) params.set("sheet", byId("sheet").value.trim());
  byId("submit").disabled = true;
  status.textContent = "正在上传并处理批次…";
  try {
    const report = await request("/api/batches?" + params, {
      method: "POST", headers: { "X-Governance-Upload": "1" }, body: input,
    });
    reports = [report, ...reports.filter((item) => item.batch_id !== report.batch_id)];
    window.location.hash = "/batches/" + report.batch_id;
    status.textContent = report.status === "completed" ? "批次处理完成。" : "批次已暂停，请查看详情。";
    await loadHistory().catch((error) => { byId("history-status").textContent = error.message; });
  } catch (error) {
    status.textContent = error.message;
  } finally {
    byId("submit").disabled = false;
  }
});

async function initialize() {
  const [items, settings] = await Promise.all([request("/api/sources"), request("/api/settings")]);
  uploadLimitMiB = settings.max_upload_mib;
  source.replaceChildren();
  for (const item of items) {
    profiles.set(item.id, item);
    const option = node("option", item.type + " · " + item.label);
    option.value = item.id;
    source.append(option);
  }
  updateInput();
  byId("submit").disabled = false;
  await loadHistory();
}

const routeAliases = { overview: "/overview", "import-title": "/import", "history-title": "/batches", "rules-title": "/rules" };
const pageTitles = { overview: "治理概览", batches: "治理批次", detail: "批次详情", rules: "治理规则", records: "数据查询" };
let activeRoute;
let requestedRules = false;

function routePage() {
  const hash = window.location.hash.slice(1);
  const path = routeAliases[hash] || hash;
  const batch = /^\/batches\/([a-f0-9]{32})$/.exec(path)?.[1];
  const report = batch && reports.find((item) => item.batch_id === batch);
  const pageName = batch ? (report ? "detail" : "batches")
    : ["/batches", "/rules", "/records"].includes(path) ? path.slice(1) : "overview";
  const nextRoute = pageName + (report ? ":" + batch : "");
  const changed = nextRoute !== activeRoute;
  activeRoute = nextRoute;
  for (const section of document.querySelectorAll("[data-page]")) section.hidden = section.dataset.page !== pageName;
  const nav = pageName === "detail" ? "batches" : pageName;
  for (const link of document.querySelectorAll("[data-nav]")) {
    if (link.dataset.nav === nav) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = pageTitles[pageName] + " · 数据治理工作台";
  if (changed) window.scrollTo(0, 0);
  if (path === "/import") byId("import-title").focus();
  if (pageName === "detail" && changed) showDetails(report);
  if (pageName !== "detail") previewRequest?.abort();
  if (batch && !report && reportsLoaded) byId("history-status").textContent = "未找到该批次。";
  if (pageName === "rules" && !requestedRules) {
    requestedRules = true;
    loadRules();
  }
  if (pageName === "records" && changed) openRecords();
}

window.addEventListener("hashchange", routePage);
routePage();
initialize().catch((error) => {
  for (const id of ["overview-status", "history-status", "form-status"]) byId(id).textContent = error.message;
});
