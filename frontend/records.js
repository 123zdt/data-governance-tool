import { byId, node } from "./dom.js";

const view = {
  form: byId("record-search"), category: byId("record-category"),
  field: byId("record-field"), keyword: byId("record-keyword"),
  source: byId("record-source"), batch: byId("record-batch"),
  submit: byId("record-submit"), status: byId("record-status"),
  table: byId("record-table"), pager: byId("record-pages"),
  previous: byId("record-prev"), next: byId("record-next"),
  pageLabel: byId("record-page-label"), dialog: byId("record-dialog"),
  detail: byId("record-detail"),
};
const number = new Intl.NumberFormat("zh-CN");
const categories = new Map();
let resultsRequest;
let detailRequest;
let currentSearch;
let page = 1;
let initialization;

async function get(path, params, signal) {
  const response = await fetch(path + (params ? "?" + params : ""), { signal });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "查询失败");
  return payload;
}

function option(label, value) {
  const item = node("option", label);
  item.value = value;
  return item;
}

function configureFields() {
  const current = categories.get(view.category.value);
  view.field.replaceChildren(option("全部可搜索字段", ""),
    ...current.fields.filter((field) => field.searchable).map((field) => option(field.label, field.id)));
  view.source.replaceChildren(option("全部来源", ""),
    ...current.sources.map((source) => option(source.label, source.id)));
}

function stringify(value) {
  if (value == null) return "—";
  if (Array.isArray(value) && value.every((item) => typeof item !== "object")) return value.join("、");
  return typeof value === "object" ? JSON.stringify(value, null, 2) : String(value);
}

async function showRecord(category, recordId) {
  detailRequest?.abort();
  const controller = new AbortController();
  detailRequest = controller;
  view.detail.replaceChildren(node("p", "正在读取数据库记录…", "hint"));
  view.dialog.showModal();
  try {
    const record = await get("/api/records/detail", new URLSearchParams({
      category, id: recordId,
    }), controller.signal);
    if (controller.signal.aborted) return;
    const batch = node("a", "查看所属治理批次");
    batch.href = "#/batches/" + record.batch_id;
    batch.addEventListener("click", () => view.dialog.close());
    const labels = new Map(categories.get(category).fields.map(({ id, label }) => [id, label]));
    const items = [
      ["批次编号", record.batch_id], ["数据来源", record.source_id],
      ["处理结果", record.disposition === "published" ? "直接发布" : "带警告发布"],
      ["原始行位置", record.original_records],
      ...Object.entries(record.payload).map(([key, value]) => [labels.get(key) || key, value]),
    ];
    const list = node("dl", "", "record-detail-list");
    for (const [label, value] of items) {
      const term = node("dt", label);
      const definition = node("dd", stringify(value));
      list.append(term, definition);
    }
    view.detail.replaceChildren(batch, list);
  } catch (error) {
    if (!controller.signal.aborted) view.detail.replaceChildren(node("p", error.message));
  }
}

function renderRows(category, rows) {
  const config = categories.get(category);
  const fields = config.fields;
  const sources = new Map(config.sources.map(({ id, label }) => [id, label]));
  const header = document.createElement("thead");
  const heading = header.insertRow();
  for (const label of [...fields.map((field) => field.label), "来源", "操作"]) {
    const cell = node("th", label);
    cell.scope = "col";
    heading.append(cell);
  }
  const body = document.createElement("tbody");
  for (const row of rows) {
    const tr = body.insertRow();
    for (const { id } of fields) {
      const text = stringify(row[id]);
      const cell = node("td", text.length > 110 ? text.slice(0, 110) + "…" : text);
      cell.title = text;
      tr.append(cell);
    }
    tr.append(node("td", sources.get(row.source_id) || row.source_id));
    const button = node("button", "详情", "file-button");
    button.type = "button";
    button.addEventListener("click", () => showRecord(category, row.record_id));
    tr.insertCell().append(button);
  }
  view.table.replaceChildren(header, body);
  view.table.hidden = !rows.length;
}

async function fetchPage(target) {
  resultsRequest?.abort();
  const controller = new AbortController();
  resultsRequest = controller;
  const params = new URLSearchParams(currentSearch);
  params.set("page", target);
  view.status.textContent = "正在查询数据库…";
  view.pager.hidden = true;
  view.table.hidden = true;
  try {
    const result = await get("/api/records", params, controller.signal);
    if (controller.signal.aborted) return;
    page = result.page;
    renderRows(params.get("category"), result.records);
    const last = Math.max(1, Math.ceil(result.total / result.page_size));
    view.status.textContent = result.total
      ? "共 " + number.format(result.total) + " 条标准记录，按批次留存"
      : "没有匹配的标准记录";
    view.pageLabel.textContent = "第 " + number.format(page) + " / " + number.format(last) + " 页";
    view.previous.disabled = page <= 1;
    view.next.disabled = page >= last;
    view.pager.hidden = !result.total || last === 1;
  } catch (error) {
    if (!controller.signal.aborted) view.status.textContent = error.message;
  }
}

function submit() {
  currentSearch = {
    category: view.category.value, field: view.field.value, q: view.keyword.value.trim(),
    source: view.source.value, batch: view.batch.value.trim(),
  };
  return fetchPage(1);
}

export function openRecords() {
  if (initialization) return initialization;
  initialization = (async () => {
    view.status.textContent = "正在加载查询字段…";
    try {
      for (const config of await get("/api/records/options")) categories.set(config.category, config);
      view.category.replaceChildren(...[...categories.keys()].map((key) => option(key, key)));
      configureFields();
      view.submit.disabled = false;
      await submit();
    } catch (error) {
      initialization = undefined;
      view.status.textContent = error.message;
    }
  })();
  return initialization;
}

view.category.addEventListener("change", () => {
  configureFields();
  submit();
});
view.form.addEventListener("submit", (event) => { event.preventDefault(); submit(); });
view.previous.addEventListener("click", () => fetchPage(page - 1));
view.next.addEventListener("click", () => fetchPage(page + 1));
view.dialog.addEventListener("close", () => detailRequest?.abort());
