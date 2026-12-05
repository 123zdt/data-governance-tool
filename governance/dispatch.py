"""Supported sources and the shared HTTP import entry point."""
from .sources import alerts, assets, vulnerabilities, work_orders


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


def import_file(profile, path, output, encoding, sheet):
    if profile in {"tianqiong2", "tq"}:
        return alerts.govern(path, output, encoding, source_id=profile)
    if profile == "scanner":
        return vulnerabilities.govern(path, output, encoding)
    if profile == "isop_work_order":
        return work_orders.govern(path, output, sheet)
    return assets.govern(path, output, profile, sheet)
