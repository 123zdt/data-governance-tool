import { byId, node } from "./dom.js";

const rulesCache = new Map();
let ruleLoad = 0;
function parseRules(markdown) {
  const sections = [];
  let section;
  for (const line of markdown.split(/\r?\n/)) {
    if (line.startsWith("## ")) {
      section = { title: line.slice(3), header: [], rows: [], notes: [] };
      sections.push(section);
    } else if (section && line.startsWith("|")) {
      if (/^\|\s*:?-{3,}/.test(line)) continue;
      const cells = line.slice(1, -1).split(/(?<!\\)\|/).map((value) =>
        value.trim().replace(/\\\|/g, "|").replace(/&#124;/g, "|").replace(/\*\*|[\x60]/g, ""));
      if (!section.header.length) section.header = cells;
      else section.rows.push(cells);
    } else if (section && line.trim()) {
      section.notes.push(line.replace(/^-\s+/, "").replace(/\*\*|[\x60]/g, ""));
    }
  }
  return sections;
}

function renderRules() {
  const sections = rulesCache.get(byId("rule-document").value);
  if (!sections) return;
  const query = byId("rule-search").value.trim().toLowerCase();
  const selected = byId("rule-section").value;
  const matches = (text) => text.toLowerCase().includes(query);
  const results = byId("rule-results");
  results.replaceChildren();
  for (const section of sections) {
    if (selected && section.title !== selected) continue;
    const titleMatches = matches(section.title);
    const rows = section.rows.filter((row) => titleMatches || matches(row.join(" ")));
    const notes = section.notes.filter((note) => titleMatches || matches(note));
    if (!rows.length && !notes.length) continue;
    results.append(node("h3", section.title));
    for (const note of notes) results.append(node("p", note));
    if (!rows.length) continue;
    const wrapper = node("div", "", "table-wrap");
    const table = node("table", "");
    const header = table.createTHead().insertRow();
    for (const label of section.header) {
      const cell = node("th", label);
      cell.scope = "col";
      header.append(cell);
    }
    const body = table.createTBody();
    for (const row of rows) {
      const tr = body.insertRow();
      for (const text of row) tr.append(node("td", text));
    }
    wrapper.append(table);
    results.append(wrapper);
  }
  byId("rule-status").textContent = results.children.length ? "" : "没有匹配的规则";
}

export async function loadRules() {
  const version = ++ruleLoad;
  const kind = byId("rule-document").value;
  const selector = byId("rule-section");
  const status = byId("rule-status");
  selector.replaceChildren(node("option", "全部章节"));
  selector.options[0].value = "";
  byId("rule-results").replaceChildren();
  status.textContent = "正在加载规则…";
  try {
    if (!rulesCache.has(kind)) {
      const response = await fetch("/api/rules/" + kind);
      if (!response.ok) throw new Error("规则文档暂不可读取");
      rulesCache.set(kind, parseRules(await response.text()));
    }
    if (version !== ruleLoad) return;
    for (const section of rulesCache.get(kind)) selector.append(node("option", section.title));
    renderRules();
  } catch (error) {
    if (version === ruleLoad) status.textContent = error.message;
  }
}

byId("rule-document").addEventListener("change", loadRules);
byId("rule-section").addEventListener("change", renderRules);
byId("rule-search").addEventListener("input", renderRules);
