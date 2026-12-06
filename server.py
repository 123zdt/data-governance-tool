"""Local HTTP API and static workspace for the governance tool."""
import argparse
import json
import logging
import os
import re
import shutil
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from governance.dispatch import SOURCES, import_file
from governance.query import options as record_options, record_detail, search_records
from governance.storage import DSN_ENV, import_batch, storage_statuses

FRONTEND = Path(__file__).with_name("frontend")
RULE_DOCUMENTS = {
    "/api/rules/fields": "数据治理逐字段规则V0.1.md",
    "/api/rules/quality": "数据治理质量检测规则表V0.1.md",
}
DEFAULT_UPLOAD_MIB = 256
STATIC = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/rules.js": ("rules.js", "text/javascript"),
    "/dom.js": ("dom.js", "text/javascript"),
    "/records.js": ("records.js", "text/javascript"),
    "/styles.css": ("styles.css", "text/css"),
}
ARTIFACTS = {
    "report.json", "issues.jsonl", "standard_alerts.jsonl", "standard_work_orders.jsonl",
    "standard_assets.jsonl", "standard_findings.jsonl", "original.csv", "original.xlsx",
}


class Handler(BaseHTTPRequestHandler):
    def read_records(self, url):
        if url.path == "/api/records/options":
            return self.reply(200, record_options())
        if not self.server.database_url:
            return self.reply(503, {"error": "数据库尚未配置"})
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        category = query.get("category", "")
        try:
            if url.path == "/api/records/detail":
                result = record_detail(self.server.database_url, category, int(query.get("id", "0")))
                if result is None:
                    return self.reply(404, {"error": "未找到记录"})
            else:
                result = search_records(
                    self.server.database_url, category, field=query.get("field", ""),
                    keyword=query.get("q", ""), source=query.get("source", ""),
                    batch=query.get("batch", ""), page=int(query.get("page", "1")),
                )
        except ValueError as error:
            return self.reply(400, {"error": str(error)})
        except Exception as error:
            logging.error("Database search failed (%s)", type(error).__name__)
            return self.reply(503, {"error": "暂无法查询数据库，请确认服务可用或缩小搜索范围"})
        return self.reply(200, result)

    def store_batch(self, folder):
        try:
            return import_batch(folder, self.server.database_url)
        except Exception as error:
            logging.error("Database write for batch %s failed (%s)", folder.name, type(error).__name__)
            return "failed"

    def handle_one_request(self):
        self.connection.settimeout(60)
        super().handle_one_request()

    def valid_host(self):
        if self.headers.get("Host") in {f"localhost:{self.server.server_port}", f"127.0.0.1:{self.server.server_port}"}:
            return True
        self.reply(HTTPStatus.BAD_REQUEST, {"error": "请使用本机地址访问"})
        return False

    def reply(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve_file(self, path, content_type, attachment=False):
        with path.open("rb") as stream:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(path.stat().st_size))
            if attachment:
                self.send_header("Content-Disposition", f'attachment; filename="{path.name}"')
            self.end_headers()
            shutil.copyfileobj(stream, self.wfile)

    def do_GET(self):
        if not self.valid_host():
            return
        url = urlsplit(self.path)
        path = url.path
        if path in {"/api/records", "/api/records/options", "/api/records/detail"}:
            return self.read_records(url)
        if path in STATIC:
            filename, content_type = STATIC[path]
            return self.serve_file(FRONTEND / filename, content_type + "; charset=utf-8")
        if path in RULE_DOCUMENTS:
            document = FRONTEND.parent / "治理方案" / RULE_DOCUMENTS[path]
            if document.is_file():
                return self.serve_file(document, "text/plain; charset=utf-8")
            return self.reply(404, {"error": "规则文档不存在"})
        if path == "/api/settings":
            return self.reply(200, {"max_upload_mib": self.server.upload_limit_mib})
        if path == "/api/sources":
            return self.reply(200, [{"id": key, "type": category, "label": name, "extension": ext}
                                    for key, (category, name, ext) in SOURCES.items()])
        if path == "/api/batches":
            reports = sorted(self.server.output.glob("*/report.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            reports = [json.loads(report.read_text(encoding="utf-8")) for report in reports
                       if re.fullmatch(r"[a-f0-9]{32}", report.parent.name)]
            if self.server.database_url:
                try:
                    states = storage_statuses(self.server.database_url, [r["batch_id"] for r in reports])
                except Exception as error:
                    logging.error("Database status lookup failed (%s)", type(error).__name__)
                    states = dict.fromkeys((r["batch_id"] for r in reports), "unavailable")
                for report in reports:
                    report["storage_status"] = states.get(report["batch_id"], "pending")
            return self.reply(200, reports)
        match = re.fullmatch(r"/api/batches/([a-f0-9]{32})/([a-z_.]+)", path)
        if match:
            batch, artifact = match.groups()
            file = self.server.output / batch / artifact
            if artifact in ARTIFACTS and file.is_file():
                return self.serve_file(file, "application/octet-stream", attachment=True)
        return self.reply(404, {"error": "未找到请求的数据"})

    def do_POST(self):
        if not self.valid_host():
            return
        url = urlsplit(self.path)
        retry = re.fullmatch(r"/api/batches/([a-f0-9]{32})/storage", url.path)
        if url.path != "/api/batches" and not retry:
            return self.reply(404, {"error": "未找到请求的接口"})
        if self.headers.get("X-Governance-Upload") != "1":
            return self.reply(400, {"error": "缺少上传请求标识"})
        if retry:
            if not self.server.database_url:
                return self.reply(503, {"error": "数据库尚未配置"})
            folder = self.server.output / retry[1]
            report_path = folder / "report.json"
            if not report_path.is_file():
                return self.reply(404, {"error": "未找到对应批次"})
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["storage_status"] = self.store_batch(folder)
            return self.reply(200, report)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        profile = query.get("source")
        filename = query.get("filename", "")
        if (profile not in SOURCES or not filename or len(filename) > 180
                or re.search(r'[<>:"/\\|?*\x00-\x1f]', filename)
                or Path(filename).suffix.lower() != SOURCES[profile][2]):
            return self.reply(400, {"error": "请检查数据来源、文件名及格式"})
        encoding = query.get("encoding", "utf-8-sig")
        if encoding not in {"utf-8-sig", "gb18030"}:
            return self.reply(400, {"error": "编码须为 UTF-8 或 GB18030"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if not 0 < length <= self.server.upload_limit_mib * 1024 * 1024:
            return self.reply(413, {"error": f"请选择非空且不超过 {self.server.upload_limit_mib} MiB 的文件"})
        try:
            with tempfile.TemporaryDirectory(prefix="governance-upload-") as directory:
                file = Path(directory) / filename
                with file.open("wb") as stream:
                    while length:
                        chunk = self.rfile.read(min(length, 64 * 1024))
                        if not chunk:
                            return self.reply(400, {"error": "文件上传中断"})
                        stream.write(chunk)
                        length -= len(chunk)
                folder, _ = import_file(profile, file, self.server.output, encoding, query.get("sheet"))
                report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
                if self.server.database_url:
                    report["storage_status"] = self.store_batch(folder)
        except Exception:
            logging.exception("Batch import failed")
            return self.reply(500, {"error": "处理失败，请查看服务端日志"})
        return self.reply(201, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("batches"))
    parser.add_argument("--max-upload-mib", type=int, default=DEFAULT_UPLOAD_MIB)
    options = parser.parse_args()
    if options.max_upload_mib < 1:
        parser.error("--max-upload-mib 须为正整数")
    with ThreadingHTTPServer(("127.0.0.1", options.port), Handler) as server:
        server.upload_limit_mib = options.max_upload_mib
        server.output = options.output.resolve()
        server.database_url = os.environ.get(DSN_ENV)
        server.output.mkdir(parents=True, exist_ok=True)
        print(f"数据治理工作台 http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
