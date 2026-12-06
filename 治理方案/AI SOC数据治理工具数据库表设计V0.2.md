# AI SOC 数据治理工具数据库表设计 V0.2

本期采用 **6 张 PostgreSQL 表**，用于保存本地 CSV、Excel 的治理结果，并供工作台按批次查看。四张业务表分别保存告警、工单、资产、漏洞发现，另设一张批次表和一张异常明细表。原始文件继续保存在受控批次目录，数据库保存引用和校验值。

本期以批次为单位留存。同一个业务标识在不同批次中可以各有一条标准记录，查询时明确批次范围。跨批次当前版本、历史版本和同步游标待甲方 API 契约明确后设计。本文为现阶段实施口径，V0.1 的扩展模型作为后续参考。

字段语义见[逐字段规则](数据治理逐字段规则V0.1.md)，处置判定见[质量检测规则](数据治理质量检测规则表V0.1.md)。

## 1. 六张表的关系

```mermaid
flowchart LR
    B["ingest_batch 批次与统计"]
    B --> A["alert 标准告警"]
    B --> W["work_order 标准工单"]
    B --> S["asset 标准资产"]
    B --> V["vulnerability_finding 标准漏洞发现"]
    B --> Q["quality_issue 异常明细"]
```

五张结果表均通过 `batch_id` 外键关联批次。批次与文件来源对应。入库根据 `report.json` 的 `source` 流转到指定的业务表，并核对标准文件类型。

| 批次来源 | 标准产物 | 业务表 |
| --- | --- | --- |
| `tq`、`tianqiong2` | `standard_alerts.jsonl` | `alert` |
| `isop_work_order` | `standard_work_orders.jsonl` | `work_order` |
| `huawei_ecs`、`huawei_domain`、`private_ecs`、`internal_host` | `standard_assets.jsonl` | `asset` |
| `scanner` | `standard_findings.jsonl` | `vulnerability_finding` |

天穹 1 和天穹 2 共用标准告警表，设备解析差异由字段映射处理。四类资产共用标准资产表，按 `source_id` 区分台账来源，按 `asset_kind` 区分主机或域名。

## 2. 批次表 ingest_batch

一行代表一次已登记的治理批次。目录里的 32 位十六进制批次号写入 `uuid` 字段，保留与历史产物的对应关系。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `batch_id` | `uuid` | 主键，沿用原治理批次 ID。 |
| `source_id`、`entity_type` | `text` | 来源配置、业务类别。入库按来源配置确定类别。 |
| `input_kind` | `text` | 当前为 `file`。API 联调后可增加 `api`。 |
| `original_name`、`original_ref`、`original_sha256` | `text` | 原件显示名称、受控位置、内容校验值。原件实际存在时计算校验值。 |
| `rule_version` | `text` | 本批使用的治理规则版本。 |
| `governance_status`、`storage_status` | `text` | 分开记录治理状态和数据库写入状态。写入状态取 `pending`、`completed`、`failed`。 |
| `records_read`、`published_count`、`warning_count`、`isolated_count`、`duplicate_count` | `bigint` | 原报告读取量及四类处置数量。暂停批次没有统计时留空。 |
| `report_details` | `jsonb` | 保存规则次数、字段差异、解析参数、暂停原因和关联检查状态。 |
| `created_at`、`stored_at` | `timestamptz` | 批次登记时间、结果入库时间。 |
| `storage_error` | `text` | 写库失败时的错误摘要。 |

主查询索引为 `(source_id, created_at)`。完成治理且入库成功时，读取量等于直接发布、带警告发布、隔离、重复四项之和。治理暂停时可仅登记报告，业务表行数为零。

## 3. 四张标准业务表

每张业务表一行代表**本批发布的一条标准记录**。四张表共用以下字段：

| 公共字段 | 类型 | 说明 |
| --- | --- | --- |
| `record_id` | `bigint generated always as identity` | 表内主键。 |
| `batch_id` | `uuid` | 非空外键，指向 `ingest_batch.batch_id`。 |
| `source_id` | `text` | 与批次来源一致，方便查询。 |
| `original_order` | `integer` | 标准 JSONL 中的行序号。唯一约束为 `(batch_id, original_order)`。 |
| `original_records` | `jsonb` | 原始位置列表。CSV 保存记录序号和起始行，Excel 保存工作表和行号。同批重复合并时可有多个位置。 |
| `disposition` | `text` | 仅允许 `published` 和 `published_with_warning`。 |
| `payload` | `jsonb` | 完整标准业务字段，用于回查和后续扩展。 |

| 表 | 常用查询字段 | 建议索引 |
| --- | --- | --- |
| `alert` | `alert_id text`、`rule_id text`、`alert_name text`、`alert_severity text`、`source_ip inet`、`destination_ip inet`、`collected_at timestamptz`、`raw_event_ids text[]` | `(source_id, alert_id)`、`(source_id, collected_at)`。 |
| `work_order` | `work_order_id text`、`alert_id text`、`alert_source_system text`、`work_order_status text`、`opened_at timestamptz`、`closed_at timestamptz`、`assessment jsonb` | `(source_id, work_order_id)`、`(alert_source_system, alert_id)`。 |
| `asset` | `asset_kind text`、`source_asset_id text`、`asset_name text`、`domain text`、`service_port integer`、`ip_addresses inet[]`、`business_system text`、`region text` | `(source_id, domain)`、`(source_id, source_asset_id)`。IP 列表暂存同一行，后续按反查负载决定是否增加索引。 |
| `vulnerability_finding` | `finding_id text`、`title text`、`vulnerability_severity text`、`finding_status text`、`cve_ids text[]`、`affected_ips inet[]`、`evidence_ref jsonb` | `(source_id, finding_id)`、`finding_status`。 |

标识按文本保存以保留前导零。查询时间列只接收明确时区且有具体时刻的数据，其他时间表达保留于 `payload`。同一 CVE 的多条资产发现独立保存。工单告警引用可在告警到齐后查询，保留引用但暂不设置跨业务表强外键。主机多 IP 用数组保存，域名及端口沿用当前校验与发布规则。

## 4. 异常明细表 quality_issue

一行代表某条原始记录命中的**一项问题**。一条原始记录可能命中多项，因此异常数量和隔离记录数分别统计。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `issue_id` | `bigint generated always as identity` | 主键。 |
| `batch_id` | `uuid` | 非空外键，关联批次。 |
| `location_key`、`original_record` | `text`、`jsonb` | 可复现的原始位置键和完整定位。 |
| `issue_order` | `integer` | 原始行内的问题序号。唯一约束为 `(batch_id, location_key, issue_order)`。 |
| `business_key` | `text` | 可空。有有效告警 ID、资产线索、工单 ID 或漏洞标识时填写。 |
| `disposition`、`rule_code`、`field_name`、`reason` | `text` | 最终处置、规则编号、问题字段和具体原因。 |

索引使用 `(batch_id, disposition)`。带警告发布的行同时出现在业务表和异常表；隔离行与重复行根据原始行定位在异常表回查。批次隔离数统计不同的隔离行位置，规则次数统计问题行数。

## 5. 现有批次回填和重试

1. 读取 `report.json`，登记批次号、来源、规则版本、统计及原件位置。暂停批次直接登记暂停原因。
2. 读取对应的 `standard_*.jsonl`，按照其行序号、标准字段和原始行位置写入业务表。校验标准记录数等于直接发布数加带警告发布数。
3. 读取 `issues.jsonl`，把每行的 `issues` 数组展开写入异常表。按不同的原始位置核对隔离和重复记录数。
4. 在同一事务写入业务表、异常表并更新入库状态。写入失败回滚结果，在独立事务登记失败状态。重试沿用原批次号。已完成且产物校验一致的批次可直接返回完成；同号产物发生变化时登记冲突并要求以新批次重跑。
5. 单独核对两项数据量。业务表按标准 JSONL 行数计数，原始记录处置按报告及原始位置计数。两者可按批次对账。

## 6. API 接入与验收

首次 API 联调可继续使用六张表。批次改为记录接口来源和原始响应引用，原始位置改为响应页及页内序号。定时轮询后再根据接口实际提供的游标、更新时间或快照能力增加同步进度管理。跨批次当前状态需要业务确认版本依据和更新策略后再实施。

本阶段验收覆盖四类现有批次回填、原件及隔离原因回查、批次计数一致、同一批次重复提交以及事务失败重试。编写方案无需启动数据库。建表、回填和验证时使用本机 PostgreSQL 或可访问的测试库。

## 7. 本地实现入口

在「治理工具」目录安装 `requirements.txt` 中的依赖，配置环境变量 `GOVERNANCE_DATABASE_URL` 为可访问测试库的连接字符串。使用以下命令建表、回填及启动工作台：

```powershell
python -m governance.storage --init
python -m governance.storage "batches/<批次编号>"
python server.py
```

回填命令可一次接收多个批次目录。配置数据库后的工作台会在治理完成后尝试入库，并在批次详情显示入库状态。历史批次和入库失败批次可从详情点击「写入数据库」。没有配置数据库时继续按文件批次运行。同批次重试复用已有批次号，跨批次按原结果存档。
