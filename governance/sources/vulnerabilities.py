"""Normalize the company scanner CSV export."""
import ipaddress
import re
from datetime import datetime
from urllib.parse import urlsplit

from ..batch import issue, run_batch
from ..readers import read_csv
from ..values import convert, parse_ips

FIELDS = {
    "序号": ("source_row_number", "identifier"),
    "漏洞标识": ("finding_id", "identifier"),
    "漏洞级别": ("vulnerability_severity", "identifier"),
    "漏洞标题": ("title", "text"),
    "漏洞类型": ("source_category", "identifier"),
    "CVE 编号": ("cve_ids", "list"),
    "CNVD 编号": ("cnvd_ids", "list"),
    "CNNVD 编号": ("cnnvd_ids", "list"),
    "影响资产": ("affected_asset_raw", "verbatim"),
    "资产分组": ("asset_group", "text"),
    "资产标签": ("asset_tags", "list"),
    "扫描对象": ("scan_target_raw", "verbatim"),
    "漏洞证明": ("evidence_ref", "reference"),
    "漏洞描述": ("description", "verbatim"),
    "漏洞危害": ("potential_impact", "verbatim"),
    "漏洞建议": ("recommendation", "verbatim"),
    "状态": ("finding_status", "identifier"),
    "漏洞专题": ("topic", "text"),
    "首次发现": ("first_seen_at", "time"),
    "最后发现": ("last_seen_at", "time"),
    "详情链接": ("source_url", "text"),
    "系统空间": ("source_space", "identifier"),
}


def scan_target(value):
    if not value:
        return {}
    value = value.strip()
    try:
        return {"scan_ip": str(ipaddress.ip_address(value))}
    except ValueError:
        pass
    parts = urlsplit(value if "://" in value or value.startswith("//") else "//" + value)
    if not parts.hostname or parts.username or parts.password:
        raise ValueError("无法识别扫描对象")
    target = {"scan_port": parts.port, "scan_path": parts.path or None}
    try:
        target["scan_ip"] = str(ipaddress.ip_address(parts.hostname))
    except ValueError:
        target["scan_domain"] = convert(parts.hostname, "domain")
    return target


def standardize(raw):
    data = dict.fromkeys(("affected_ips", "scan_ip", "scan_domain", "scan_port", "scan_path"))
    issues, invalid = [], {}
    for field, (target, kind) in FIELDS.items():
        value = raw.get(field, "")
        if field == "影响资产" and not value.strip():
            value = raw.get("影响资产ip", "")
        try:
            parsed = convert(value, kind)
            if kind == "list" and parsed is not None:
                parsed = list(dict.fromkeys(item.strip() for item in re.split(r"[,，;；\r\n]+", parsed) if item.strip()))
            elif kind == "reference" and parsed is not None:
                parsed = {"column": field, "file": "original.csv"}
            data[target] = parsed
            if field == "影响资产":
                data["affected_ips"], bad_items = parse_ips(value)
                if bad_items:
                    raise ValueError("影响资产包含无效地址")
            elif field == "扫描对象":
                data.update(scan_target(parsed))
            elif kind == "time" and parsed and (len(parsed) == 10 or datetime.fromisoformat(parsed).tzinfo is None):
                issues.append(issue("R07", field, "来源时区或具体时刻未确认"))
        except ValueError:
            data.setdefault(target, None)
            invalid[field] = value
            issues.append(issue("R04", field, "值不符合来源转换规则"))

    first, last = data["first_seen_at"], data["last_seen_at"]
    if first and last:
        start, end = datetime.fromisoformat(first), datetime.fromisoformat(last)
        if (start.tzinfo is None) == (end.tzinfo is None) and end < start:
            issues.append(issue("R07", "最后发现", "最后发现时间早于首次发现时间"))
    # Evidence is retained only in the original export but is still compared for duplicate detection.
    if data["evidence_ref"]:
        invalid["漏洞证明"] = raw["漏洞证明"]
    return data, issues, invalid


def govern(source, output, encoding):
    return run_batch(
        source, output, lambda path, enc: read_csv(path, enc, FIELDS, {"影响资产ip"}, "漏洞标识", standardize),
        archive_suffix=".csv", encoding=encoding, source_id="scanner", key="finding_id",
        identity_column="漏洞标识", filename="standard_findings.jsonl",
        association_checks={"assets": "not_verified", "evidence": "original_file"},
        comparable=lambda data: {key: value for key, value in data.items() if key != "source_row_number"},
    )
