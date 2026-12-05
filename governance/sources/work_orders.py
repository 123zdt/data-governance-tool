"""Govern one local ISOP work order workbook."""
import argparse
import json
from datetime import datetime
from pathlib import Path

from ..batch import issue, run_batch
from ..readers import read_workbook as read_xlsx
from ..values import convert


FIELDS = {
    "id": ("work_order_id", "identifier"),
    "isop_id": ("alert_id", "identifier"),
    "workOderName": ("title", "text"),
    "level": ("work_order_severity", "identifier"),
    "created_time": ("created_at", "time"),
    "fTime": ("alert_collected_at", "time"),
    "sIp": ("source_ip", "ip"),
    "DIp": ("destination_ip", "ip"),
    "source": ("alert_source_system", "identifier"),
    "dInfo": ("description", "verbatim"),
    "disInfo": ("handling_notes", "verbatim"),
    "aiAnalysis": ("ai_analysis", "verbatim"),
    "aTime": ("opened_at", "time"),
    "status": ("work_order_status", "identifier"),
    "cTime": ("closed_at", "time"),
    "disPerson": ("handler", "text"),
    "card_Id_merge": ("aggregation_ref", "verbatim"),
    "workOde_aggregation_Count": ("aggregation_count", "count"),
    "workOde_aggregation_type": ("aggregation_type", "identifier"),
    "xy_time": ("response_duration_raw", "verbatim"),
    "cz_time": ("resolution_duration_raw", "verbatim"),
    "Riskanalysis": ("risk_analysis", "verbatim"),
    "Causeanalysis": ("root_cause", "verbatim"),
    "DisposalMeasures": ("disposal_measures", "verbatim"),
    "suggestion": ("recommendation", "verbatim"),
    "woperson": ("work_order_owner", "text"),
    "company": ("responsible_company", "text"),
    "Areas": ("source_areas", "verbatim"),
    "it_centralized": ("it_responsibility", "text"),
    "workOderTpye": ("work_order_type", "identifier"),
    "workOderRegion": ("routing_region", "identifier"),
    "研判结论": ("assessment", "assessment"),
}
ORIGINAL_ONLY = {
    "eventName", "mesId", "card_status", "DocumentLink", "SLA_xy",
    "SLA_cz", "Violation", "putAside", "operator_value",
}
NEEDS_COMPLETION = {
    "Riskanalysis", "Causeanalysis", "DisposalMeasures", "suggestion",
    "woperson", "company", "it_centralized",
}


def standardize(raw):
    data = {}
    issues = []
    invalid = {}
    for field, (target, kind) in FIELDS.items():
        value = raw.get(field, "")
        try:
            parsed = convert(value, kind)
            if kind == "assessment" and parsed is not None:
                parsed = json.loads(parsed)
                if not isinstance(parsed, dict):
                    raise ValueError("研判结论须为对象")
            data[target] = parsed
        except ValueError:
            data[target] = None
            invalid[field] = value
            issues.append(issue("R04", field, "值不符合来源转换规则"))
            continue
        if parsed is None and field in NEEDS_COMPLETION:
            issues.append(issue("R05", field, "业务字段待补"))
        if kind == "time" and parsed and (len(parsed) == 10 or datetime.fromisoformat(parsed).tzinfo is None):
            issues.append(issue("R07", field, "来源时区或具体时刻未确认"))
        if field in {"xy_time", "cz_time"} and parsed is not None:
            issues.append(issue("R07", field, "时长单位未确认，保留来源值"))

    level = data["work_order_severity"]
    if level is not None and level not in {"1", "2", "3", "4"}:
        issues.append(issue("R06", "level", "工单等级超出已确认范围，保留来源值"))
    if data["alert_id"] is None:
        issues.append(issue("A01", "isop_id", "工单缺少告警引用"))
    return data, issues, invalid


def read_workbook(path, sheet):
    return read_xlsx(path, sheet, FIELDS, ORIGINAL_ONLY, "id", standardize)


def govern(path, output, sheet=None):
    return run_batch(
        path, output, lambda path, _: read_workbook(path, sheet),
        archive_suffix=".xlsx", source_id="isop_work_order", key="work_order_id",
        identity_column="id", filename="standard_work_orders.jsonl",
        association_checks={"alerts": "not_verified", "assets": "not_verified"},
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="ISOP 工单 XLSX 文件")
    parser.add_argument("--output", required=True, type=Path, help="本地批次输出目录")
    parser.add_argument("--sheet", help="工作表名称")
    options = parser.parse_args()
    if options.input.suffix.lower() != ".xlsx":
        parser.error("工单入口需要 .xlsx 文件")
    destination, status = govern(options.input, options.output, options.sheet)
    print(destination)
    return 0 if status == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
