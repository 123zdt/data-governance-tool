"""Shared scalar and list normalization."""
import ast
import ipaddress
import json
import re
from datetime import date, datetime


NULL_MARKERS = {"-", "--", "null", "n/a", "待补充"}


def convert(raw, kind):
    value = raw.strip()
    if not value or (kind not in {"text", "verbatim"} and value.casefold() in NULL_MARKERS):
        return None
    if kind in {"count", "port"}:
        if not re.fullmatch(r"[0-9]+", value):
            raise ValueError("须为非负整数")
        number = int(value)
        if kind == "port" and number > 65535:
            raise ValueError("端口超出范围")
        return number
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    if kind == "domain":
        name = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(name) > 253 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in name.split(".")
        ):
            raise ValueError("域名格式无效")
        return name
    if kind == "time":
        value = value.replace("/", "-")
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            return date.fromisoformat(value).isoformat()
        return datetime.fromisoformat(value).isoformat()
    if kind == "verbatim":
        return raw
    return value


def parse_log_ids(raw):
    value = raw.strip()
    if not value or value.casefold() in NULL_MARKERS:
        return None, False
    try:
        items = json.loads(value)
    except json.JSONDecodeError:
        try:
            items = ast.literal_eval(value)
        except (ValueError, SyntaxError, RecursionError) as error:
            raise ValueError("日志 ID 列表无法解析") from error
    if not isinstance(items, list):
        raise ValueError("日志 ID 须为列表")
    valid = [item.strip() for item in items if isinstance(item, str) and item.strip()]
    return list(dict.fromkeys(valid)), len(valid) != len(items)


def parse_ips(raw):
    value = convert(raw, "identifier")
    if value is None:
        return None, False
    if value.startswith("["):
        items, invalid = parse_log_ids(value)
    else:
        items, invalid = re.split(r"[,，;；\s]+", value), False
    addresses = []
    for item in items:
        if not item:
            continue
        try:
            address = convert(item, "ip")
            if address is not None:
                addresses.append(address)
        except ValueError:
            invalid = True
    return list(dict.fromkeys(addresses)), invalid
