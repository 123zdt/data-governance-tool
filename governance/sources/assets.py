"""Govern one local asset workbook using its source-specific fields."""
import argparse
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from ..batch import issue, run_batch
from ..readers import read_workbook
from ..values import convert, parse_ips


OWNER_FIELDS = {
    "sysName": ("business_system", "optional"),
    "sjPerson": ("operations_owner", "optional"),
    "ywPerson": ("business_owner", "optional"),
    "level": ("asset_importance", "optional"),
}
HOST_FIELDS = {
    "ecsIp": ("ip_addresses", "ip_list"),
    "sysName": ("business_system", "optional"),
    "ecsName": ("asset_name", "text"),
    "ecsCity": ("region", "identifier"),
    "sysImage": ("os_image", "text"),
    "system": ("operating_system", "text"),
    "createTime": ("created_at", "time"),
}
LEGACY_FIELDS = {"company", "Areas", "it_centralized"}
PROFILES = {
    "huawei_ecs": ("ecsIp", {
        **HOST_FIELDS, **OWNER_FIELDS,
        "id": ("source_asset_id", "identifier"),
        "cismUptime": ("updated_at", "time"),
        "sys_areas": ("business_domain", "text"),
        "sys_department": ("department", "optional"),
        "sys_username": ("cloud_account", "identifier"),
    }, LEGACY_FIELDS | {"addTime"}),
    "huawei_domain": ("HostName", {
        **OWNER_FIELDS,
        "HostName": ("domain", "domain"),
        "Eip": ("ip_addresses", "ip_list"),
        "Eip_str": ("public_ip_text", "text"),
        "sys_user": ("cloud_account", "identifier"),
        "port": ("service_port", "port"),
        "protect_status": ("protection_status", "identifier"),
        "create_time": ("created_at", "time"),
    }, LEGACY_FIELDS),
    "private_ecs": ("ecsIp", {
        **HOST_FIELDS,
        "ecsState": ("asset_status", "identifier"),
    }, set()),
    "internal_host": ("ip", {
        "ip": ("ip_addresses", "ip_list"),
        "sysid": ("business_system_id", "optional"),
        "sysname": ("asset_name", "optional"),
        "status": ("asset_status", "identifier"),
        "level": ("asset_importance", "optional"),
        "yw_department": ("department", "optional"),
        "yw_type": ("business_type", "optional"),
        "yw_os": ("operating_system", "text"),
        "yw_database": ("database_info", "text"),
        "internet": ("publicly_published", "bool"),
        "internet2": ("internet_accessible", "bool"),
        "IP_region": ("region", "text"),
        "sjuser": ("operations_owner", "optional"),
        "ywuser": ("business_owner", "optional"),
        "uptime": ("updated_at", "time"),
        "data_source": ("inventory_source", "optional"),
        "note": ("note", "verbatim"),
    }, LEGACY_FIELDS | {"yw_bk", "sj_phone_or_email", "sj_opid_fs_yh",
                        "yw_phone_or_email", "yw_opid_fs_yh", "yh_type"}),
}
BOOLEAN = {"是": True, "true": True, "1": True, "否": False, "false": False, "0": False}

def standardize(raw, fields, source):
    data = {"asset_type": source}
    issues = []
    invalid = {}
    for field, (target, kind) in fields.items():
        value = raw.get(field, "")
        try:
            if kind == "ip_list":
                data[target], bad_item = parse_ips(value)
                if bad_item:
                    invalid[field] = value
                    issues.append(issue("R04", field, "IP 列表中存在无效地址"))
            elif kind == "bool":
                boolean = convert(value, "identifier")
                data[target] = BOOLEAN[boolean.casefold()] if boolean is not None else None
            else:
                data[target] = convert(value, "identifier" if kind == "optional" else kind)
        except (ValueError, KeyError):
            data[target] = None
            invalid[field] = value
            issues.append(issue("R04", field, "值不符合来源转换规则"))
            continue
        parsed = data[target]
        if kind == "optional" and parsed is None:
            issues.append(issue("R05", field, "业务字段待补"))
        if kind == "time" and parsed and (len(parsed) == 10 or datetime.fromisoformat(parsed).tzinfo is None):
            issues.append(issue("R07", field, "来源时区或具体时刻未确认"))

    if data.get("ip_addresses") and data.get("public_ip_text"):
        try:
            text_ips, invalid_text = parse_ips(data["public_ip_text"])
        except ValueError:
            text_ips, invalid_text = None, True
        if invalid_text or set(text_ips or []) != set(data["ip_addresses"]):
            issues.append(issue("R04", "Eip_str", "公网 IP 两列存在差异，保留来源值"))
    return data, issues, invalid


def merge_overlapping_hosts(groups):
    by_ip = defaultdict(list)
    for key in groups:
        for ip in key:
            by_ip[ip].append(key)

    seen = set()
    merged = {}
    for key, rows in groups.items():
        if key in seen:
            continue
        component = list(rows)
        merged[key] = component
        seen.add(key)
        stack = [key]
        while stack:
            for ip in stack.pop():
                for neighbor in by_ip.pop(ip, []):
                    if neighbor not in seen:
                        seen.add(neighbor)
                        component.extend(groups[neighbor])
                        stack.append(neighbor)
    return merged


def comparable(data):
    if data.get("ip_addresses"):
        return {**data, "ip_addresses": sorted(data["ip_addresses"])}
    return data


def read_assets(path, sheet, source):
    identity, fields, original_only = PROFILES[source]
    groups, isolated, new, absent = read_workbook(
        path, sheet, fields, original_only, identity,
        lambda raw: standardize(raw, fields, source), lambda ips: tuple(sorted(ips)),
    )
    if identity != "HostName":
        groups = merge_overlapping_hosts(groups)
    return groups, isolated, new, absent

def govern(path, output, source, sheet=None):
    identity, fields, _ = PROFILES[source]
    return run_batch(
        path, output, lambda path, _: read_assets(path, sheet, source),
        archive_suffix=".xlsx", source_id=source, key=fields[identity][0],
        identity_column=identity, filename="standard_assets.jsonl", comparable=comparable,
        association_checks={},
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=PROFILES)
    parser.add_argument("input", type=Path, help="资产 XLSX 文件")
    parser.add_argument("--output", required=True, type=Path, help="本地批次输出目录")
    parser.add_argument("--sheet", help="工作表名称")
    options = parser.parse_args()
    if options.input.suffix.lower() != ".xlsx":
        parser.error("资产入口需要 .xlsx 文件")
    destination, status = govern(options.input, options.output, options.source, options.sheet)
    print(destination)
    return 0 if status == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
