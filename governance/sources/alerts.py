"""Govern one local Tianqiong alert export."""
import argparse
from datetime import datetime
from pathlib import Path

from ..batch import issue, run_batch
from ..readers import read_csv
from ..values import convert, parse_log_ids


SOURCE = "tianqiong2"

FIELDS = {
    "事件ID": ("alert_id", "identifier"),
    "规则类型": ("rule_type", "identifier"),
    "规则名称": ("rule_name", "text"),
    "规则ID": ("rule_id", "identifier"),
    "事件类型": ("event_type", "identifier"),
    "事件数量": ("event_count", "count"),
    "应用名称": ("application_name", "text"),
    "告警类型": ("alert_type", "identifier"),
    "告警子类型": ("alert_subtype", "identifier"),
    "原始事件ID合集": ("raw_event_ids", "ids"),
    "事件描述": ("description", "verbatim"),
    "事件名称": ("alert_name", "text"),
    "事件级别": ("alert_severity", "identifier"),
    "来源地址": ("source_ip", "ip"),
    "来源端口": ("source_port", "port"),
    "目的地址": ("destination_ip", "ip"),
    "目的端口": ("destination_port", "port"),
    "采集器接收时间": ("collected_at", "time"),
    "请求URL": ("request_url", "text"),
    "域名": ("domain", "domain"),
    "进程": ("process_name", "text"),
    "父进程": ("parent_process_name", "text"),
}
ORIGINAL_ONLY = {"应用模块", "接入设备资产ID集合", "资产名称"}

def standardize(raw):
    data = {}
    issues = []
    invalid = {}
    for field, (target, kind) in FIELDS.items():
        value = raw.get(field, "")
        try:
            if kind == "ids":
                data[target], has_invalid_item = parse_log_ids(value)
                if has_invalid_item:
                    invalid[field] = value
                    issues.append(issue("R04", field, "日志 ID 列表中含无效项"))
            else:
                data[target] = convert(value, kind)
        except ValueError:
            data[target] = None
            invalid[field] = value
            issues.append(issue("R04", field, "值不符合来源转换规则"))
    if data["collected_at"]:
        time = data["collected_at"]
        if len(time) == 10 or datetime.fromisoformat(time).tzinfo is None:
            issues.append(issue("R07", "采集器接收时间", "来源时区或具体时刻未确认"))
    if data["raw_event_ids"]:
        issues.append(issue("A03", "原始事件ID合集", "保留日志 ID，当前本地批次未接入日志回查"))
    for name in ("candidate_attack_techniques", "rule_detail", "raw_log_index_refs"):
        data[name] = None
    return data, issues, invalid

def read_batch(path, encoding):
    return read_csv(path, encoding, FIELDS, ORIGINAL_ONLY, "事件ID", standardize)

def govern(source, output, encoding, *, source_id=SOURCE):
    return run_batch(source, output, read_batch, archive_suffix=".csv",
                     encoding=encoding, source_id=source_id, key="alert_id",
                     identity_column="事件ID", filename="standard_alerts.jsonl",
                     association_checks={"assets": "not_verified", "raw_logs": "not_connected"})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="天穹 2 CSV 文件")
    parser.add_argument("--output", required=True, type=Path, help="本地批次输出目录")
    parser.add_argument("--encoding", default="utf-8-sig")
    options = parser.parse_args()
    destination, status = govern(options.input, options.output, options.encoding)
    print(destination)
    return 0 if status == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
