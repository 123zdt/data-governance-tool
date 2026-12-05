"""Local HTTP API and static workspace for the governance tool."""
import argparse
import json
import logging
import re
import shutil
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from governance.dispatch import SOURCES, import_file

FRONTEND = Path(__file__).with_name("frontend")
RULE_DOCUMENTS = {
    "/api/rules/fields": "数据治理逐字段规则V0.1.md",
    "/api/rules/quality": "数据治理质量检测规则表V0.1.md",
}
DEFAULT_UPLOAD_MIB = 256
SOURCES = {
    "tianqiong2": ("告警", "天穹 2 告警", ".csv"),
    "tq": ("告警", "天穹 1 告警", ".csv"),
    "isop_work_order": ("工单", "ISOP 安全工单", ".xlsx"),
    "huawei_ecs": ("资产", "华为云主机", ".xlsx"),
    "huawei_domain": ("资产", "华为云域名", ".xlsx"),
    "private_ecs": ("资产", "私有云主机", ".xlsx"),
    "internal_host": ("资产", "内网主机", ".xlsx"),
    "scanner": ("漏洞", "扫描发现", ".csv"),
}
STATIC = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/rules.js": ("rules.js", "text/javascript"),
    "/dom.js": ("dom.js", "text/javascript"),
    "/styles.css": ("styles.css", "text/css"),
}
ARTIFACTS = {
    "report.json", "issues.jsonl", "standard_alerts.jsonl", "standard_work_orders.jsonl",
    "standard_assets.jsonl", "standard_findings.jsonl", "original.csv", "original.xlsx",
}


class Handler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path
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
            return self.reply(200, [json.loads(report.read_text(encoding="utf-8")) for report in reports
                                    if re.fullmatch(r"[a-f0-9]{32}", report.parent.name)])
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
        if url.path != "/api/batches":
            return self.reply(404, {"error": "未找到请求的接口"})
        if self.headers.get("X-Governance-Upload") != "1":
            return self.reply(400, {"error": "缺少上传请求标识"})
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
        server.output.mkdir(parents=True, exist_ok=True)
        print(f"数据治理工作台 http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
