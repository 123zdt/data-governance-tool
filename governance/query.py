"""Read-only search over the four published PostgreSQL business tables."""
from ipaddress import ip_address
from uuid import UUID

from psycopg import sql
from psycopg.rows import dict_row

from .dispatch import SOURCES
from .storage import TABLES, connection

# Keys are both public field identifiers and columns declared in schema.sql.
SEARCH_FIELDS = {
    "告警": {
        "alert_id": ("事件 ID", "text"), "alert_name": ("告警名称", "text"),
        "rule_id": ("规则 ID", "text"), "alert_severity": ("告警等级", "text"),
        "source_ip": ("来源 IP", "ip"), "destination_ip": ("目的 IP", "ip"),
    },
    "工单": {
        "work_order_id": ("工单 ID", "text"), "alert_id": ("关联告警 ID", "text"),
        "work_order_status": ("工单状态", "text"), "opened_at": ("产生时间", "display"),
    },
    "资产": {
        "source_asset_id": ("来源资产 ID", "text"), "asset_name": ("资产名称", "text"),
        "domain": ("域名", "text"), "ip_addresses": ("资产 IP", "ips"),
        "business_system": ("业务系统", "text"), "region": ("地域", "text"),
    },
    "漏洞": {
        "finding_id": ("漏洞标识", "text"), "title": ("漏洞标题", "text"),
        "finding_status": ("漏洞状态", "text"), "vulnerability_severity": ("漏洞等级", "text"),
        "cve_ids": ("CVE 编号", "list"), "affected_ips": ("影响资产 IP", "ips"),
    },
}
PAGE_SIZE = 25


def options():
    return [
        {
            "category": category,
            "fields": [{"id": key, "label": label, "searchable": kind != "display"}
                       for key, (label, kind) in fields.items()],
            "sources": [{"id": key, "label": label} for key, (kind, label, _) in SOURCES.items()
                        if kind == category],
        }
        for category, fields in SEARCH_FIELDS.items()
    ]


def category_table(category):
    if category not in SEARCH_FIELDS:
        raise ValueError("请选择有效的数据类型")
    return sql.Identifier(TABLES[category][0])


def search_records(dsn, category, field="", keyword="", source="", batch="", page=1):
    table = category_table(category)
    fields = SEARCH_FIELDS[category]
    if field and (field not in fields or fields[field][1] == "display"):
        raise ValueError("请选择可搜索的字段")
    if not 1 <= page <= 100000 or len(keyword) > 200:
        raise ValueError("页码或关键词长度超出范围")

    conditions = [sql.SQL("b.storage_status = 'completed'")]
    params = []
    if source:
        if source not in SOURCES or SOURCES[source][0] != category:
            raise ValueError("来源与数据类型不匹配")
        conditions.append(sql.SQL("r.source_id = %s"))
        params.append(source)
    if batch:
        try:
            batch_id = UUID(batch)
        except ValueError as error:
            raise ValueError("批次编号格式无效") from error
        conditions.append(sql.SQL("r.batch_id = %s"))
        params.append(batch_id)
    keyword = keyword.strip()
    if keyword:
        if field and fields[field][1] in {"ip", "ips"}:
            try:
                address = ip_address(keyword)
            except ValueError as error:
                raise ValueError("请输入完整的 IPv4 或 IPv6 地址") from error
            operator = sql.SQL("= %s") if fields[field][1] == "ip" else sql.SQL("@> ARRAY[%s::inet]")
            conditions.append(sql.SQL("r.{} {}").format(sql.Identifier(field), operator))
            params.append(address)
        else:
            columns = [field] if field else [key for key, (_, kind) in fields.items() if kind != "display"]
            # strpos performs literal substring matching, including when the keyword contains % or _.
            conditions.append(sql.SQL("({})").format(sql.SQL(" OR ").join(
                sql.SQL("strpos(lower(r.{}::text), lower(%s)) > 0").format(sql.Identifier(col))
                for col in columns
            )))
            params.extend([keyword] * len(columns))

    base = sql.SQL(" FROM {} r JOIN ingest_batch b USING (batch_id) WHERE {}").format(
        table, sql.SQL(" AND ").join(conditions),
    )
    columns = sql.SQL(", ").join(
        sql.SQL("to_jsonb(r.{}) AS {}").format(sql.Identifier(key), sql.Identifier(key)) for key in fields
    )
    with connection(dsn) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '8s'")
        total = conn.execute(sql.SQL("SELECT count(*)") + base, params).fetchone()[0]
        with conn.cursor(row_factory=dict_row) as cur:
            rows = cur.execute(
                sql.SQL("SELECT r.record_id::text AS record_id, replace(r.batch_id::text, '-', '') AS batch_id, "
                        "r.source_id, r.disposition, {}").format(columns)
                + base + sql.SQL(" ORDER BY r.record_id DESC LIMIT %s OFFSET %s"),
                [*params, PAGE_SIZE, (page - 1) * PAGE_SIZE],
            ).fetchall()
    return {"records": rows, "page": page, "page_size": PAGE_SIZE, "total": total}


def record_detail(dsn, category, record_id):
    table = category_table(category)
    if not 1 <= record_id <= 2**63 - 1:
        raise ValueError("记录编号无效")
    with connection(dsn) as conn, conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            sql.SQL("SELECT r.record_id::text AS record_id, replace(r.batch_id::text, '-', '') AS batch_id, "
                    "r.source_id, r.disposition, r.original_records, r.payload "
                    "FROM {} r JOIN ingest_batch b USING (batch_id) "
                    "WHERE r.record_id = %s AND b.storage_status = 'completed'").format(table),
            (record_id,),
        ).fetchone()
