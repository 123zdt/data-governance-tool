"""Write completed governance artifacts to PostgreSQL."""
import argparse
import hashlib
import json
import os
from collections import Counter
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from uuid import UUID

from psycopg import connect, sql
from psycopg.types.json import Jsonb

from .dispatch import SOURCES

TABLES = {
    "告警": ("alert", "standard_alerts.jsonl", (
        "alert_id", "rule_id", "alert_name", "alert_severity", "source_ip",
        "destination_ip", "collected_at", "raw_event_ids",
    )),
    "工单": ("work_order", "standard_work_orders.jsonl", (
        "work_order_id", "alert_id", "alert_source_system", "work_order_status",
        "opened_at", "closed_at", "assessment",
    )),
    "资产": ("asset", "standard_assets.jsonl", (
        "asset_kind", "source_asset_id", "asset_name", "domain", "service_port",
        "ip_addresses", "business_system", "region",
    )),
    "漏洞": ("vulnerability_finding", "standard_findings.jsonl", (
        "finding_id", "title", "vulnerability_severity", "finding_status",
        "cve_ids", "affected_ips", "evidence_ref",
    )),
}
COUNT_KEYS = ("published", "published_with_warning", "isolated", "duplicate")
DSN_ENV = "GOVERNANCE_DATABASE_URL"


def connection(dsn):
    return connect(dsn, connect_timeout=5)


def initialize(dsn):
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    with connection(dsn) as conn:
        conn.execute(schema)


def fingerprint(paths):
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.name.encode("utf-8") + b"\0")
        digest.update(str(path.stat().st_size).encode() + b"\0")
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    return digest.hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def json_lines(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def insert_rows(conn, table, columns, rows):
    statement = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
        sql.Identifier(table),
        sql.SQL(", ").join(map(sql.Identifier, columns)),
        sql.SQL(", ").join(sql.Placeholder() for _ in columns),
    )
    with conn.cursor() as cur:
        chunk = []
        for row in rows:
            chunk.append(row)
            if len(chunk) == 500:
                cur.executemany(statement, chunk)
                chunk.clear()
        if chunk:
            cur.executemany(statement, chunk)


def project(field, value, source):
    if field == "asset_kind":
        return "domain" if source == "huawei_domain" else "host"
    if value is None:
        return None
    if field in {"collected_at", "opened_at", "closed_at"}:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.utcoffset() is not None else None
    if field in {"assessment", "evidence_ref"}:
        return Jsonb(value)
    if field in {"ip_addresses", "affected_ips"}:
        # Explicit inet values keep psycopg from adapting these as text arrays.
        return [ip_address(address) for address in value]
    if field in {"source_ip", "destination_ip"}:
        return ip_address(value)
    return value


def standard_rows(path, batch_id, source, fields, counts, statuses):
    for number, row in enumerate(json_lines(path), 1):
        metadata = row["metadata"]
        if UUID(metadata["batch_id"]) != batch_id or metadata["source"] != source:
            raise ValueError("标准记录所属批次或来源不一致")
        disposition = metadata["disposition"]
        if disposition not in COUNT_KEYS[:2]:
            raise ValueError("标准记录处置状态无效")
        data = row["data"]
        locations = metadata["original_records"]
        if not locations:
            raise ValueError("标准记录缺少原始定位")
        counts[disposition] += 1
        key = json.dumps(locations[0], ensure_ascii=False, sort_keys=True)
        if key in statuses:
            raise ValueError("标准记录原始位置重复")
        statuses[key] = disposition
        yield (batch_id, source, number, Jsonb(locations), disposition, Jsonb(data),
               *(project(field, data.get(field), source) for field in fields))


def issue_rows(path, batch_id, source, counts, statuses):
    seen = set()
    for row in json_lines(path):
        if UUID(row["batch_id"]) != batch_id or row["source"] != source:
            raise ValueError("异常记录所属批次或来源不一致")
        locator = row["original_record"]
        key = json.dumps(locator, ensure_ascii=False, sort_keys=True)
        disposition = row["disposition"]
        if not row["issues"] or key in seen:
            raise ValueError("异常记录为空或原始位置重复")
        seen.add(key)
        if disposition in COUNT_KEYS[2:]:
            if key in statuses:
                raise ValueError("隔离或重复行已被标记为发布")
            counts[disposition] += 1
        elif disposition != "published_with_warning" or statuses.get(key) != disposition:
            raise ValueError("警告记录与标准记录不一致")
        business_key = next((str(row[name]) for name in
                             ("work_order_id", "finding_id", "alert_id", "domain", "ip_addresses")
                             if row.get(name) is not None), None)
        for number, issue in enumerate(row["issues"], 1):
            yield (batch_id, key, Jsonb(locator), number, business_key, disposition,
                   issue["rule"], issue.get("field"), issue["reason"])
    if any(status == "published_with_warning" and key not in seen for key, status in statuses.items()):
        raise ValueError("带警告发布的记录缺少异常明细")


def import_batch(folder, dsn):
    folder = folder.resolve()
    report_file = folder / "report.json"
    report = json.loads(report_file.read_text(encoding="utf-8"))
    batch_id = UUID(report["batch_id"])
    if folder.name != batch_id.hex:
        raise ValueError("批次目录与报告编号不一致")
    source = report["source"]
    category, _, suffix = SOURCES[source]
    table, artifact, fields = TABLES[category]
    original = folder / ("original" + suffix)
    original_exists = original.is_file()
    completed = report["status"] == "completed"
    standard = folder / artifact
    anomalies = folder / "issues.jsonl"
    paths = [report_file]
    if completed:
        paths.extend((standard, anomalies, original))
    elif original_exists:
        paths.append(original)
    checksum = fingerprint(paths)
    expected = report.get("counts", {})
    with connection(dsn) as conn:
        conn.execute(
            """INSERT INTO ingest_batch
               (batch_id, source_id, entity_type, original_name, original_ref, original_sha256,
                rule_version, governance_status, storage_status, records_read, published_count,
                warning_count, isolated_count, duplicate_count, report_details, artifact_sha256)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'pending', %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (batch_id) DO NOTHING""",
            (batch_id, source, table, report["filename"], str(original) if original_exists else None,
             file_sha256(original) if original_exists else None, report["rule_version"],
             report["status"], report.get("records_read"),
             *(expected.get(key) for key in COUNT_KEYS), Jsonb(report), checksum),
        )
        try:
            with conn.transaction():
                status, saved_hash = conn.execute(
                    "SELECT storage_status, artifact_sha256 FROM ingest_batch WHERE batch_id=%s FOR UPDATE",
                    (batch_id,),
                ).fetchone()
                if saved_hash != checksum:
                    raise ValueError("同一批次编号的产物已变化，请生成新批次")
                if status == "completed":
                    return "completed"
                if completed:
                    actual = Counter()
                    statuses = {}
                    insert_rows(conn, table, ("batch_id", "source_id", "original_order", "original_records",
                                              "disposition", "payload", *fields),
                                standard_rows(standard, batch_id, source, fields, actual, statuses))
                    insert_rows(conn, "quality_issue",
                                ("batch_id", "location_key", "original_record", "issue_order",
                                 "business_key", "disposition", "rule_code", "field_name", "reason"),
                                issue_rows(anomalies, batch_id, source, actual, statuses))
                    if {key: actual[key] for key in COUNT_KEYS} != expected:
                        raise ValueError("产物计数与批次报告不一致")
                if fingerprint(paths) != checksum:
                    raise ValueError("批次产物在写入期间发生变化")
                conn.execute(
                    """UPDATE ingest_batch SET storage_status='completed', stored_at=CURRENT_TIMESTAMP,
                       storage_error=NULL WHERE batch_id=%s""", (batch_id,),
                )
        except Exception as error:
            conn.execute(
                """UPDATE ingest_batch SET storage_status='failed', storage_error=%s
                   WHERE batch_id=%s AND storage_status<>'completed' AND artifact_sha256=%s""",
                (str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError)
                 else type(error).__name__, batch_id, checksum),
            )
            conn.commit()
            raise
    return "completed"


def storage_statuses(dsn, batch_ids):
    if not batch_ids:
        return {}
    with connection(dsn) as conn:
        rows = conn.execute(
            "SELECT batch_id, storage_status FROM ingest_batch WHERE batch_id=ANY(%s)",
            ([UUID(value) for value in batch_ids],),
        )
        return {batch_id.hex: status for batch_id, status in rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--init", action="store_true", help="创建六张数据库表")
    parser.add_argument("batches", nargs="*", type=Path, help="已有治理批次目录")
    options = parser.parse_args()
    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        parser.error(f"请配置环境变量 {DSN_ENV}")
    if not options.init and not options.batches:
        parser.error("请指定 --init 或批次目录")
    if options.init:
        initialize(dsn)
        print("六张表已就绪")
    for folder in options.batches:
        print(folder.name, import_batch(folder, dsn))


if __name__ == "__main__":
    main()
