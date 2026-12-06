# AI SOC 数据治理工具数据库表设计 V0.1

本版保留为后续扩展参考。当前本地批次治理的实施口径见[数据库表设计 V0.2](AI%20SOC数据治理工具数据库表设计V0.2.md)。

本方案用于将现有批次治理结果写入 PostgreSQL。第一阶段接收本地文件和已有批次，支持按批次核对和按业务标识查询。后续接入甲方 API 时，复用批次、标准记录、版本和质量表。原始文件和敏感证据保存在受控目录，数据库保存可授权回查的引用、校验值及原始定位。

字段依据见[逐字段规则](数据治理逐字段规则V0.1.md)，批次处理依据见[质量检测规则](数据治理质量检测规则表V0.1.md)。

## 1. 数据模型与查询口径

```mermaid
flowchart LR
    S["数据来源"] --> B["批次 ingest_batch"]
    B --> R["原始行处理结果 batch_row"]
    R --> Q["质量问题 quality_issue"]
    R -->|"发布或重复引用"| V["标准记录版本 record_version"]
    I["业务身份 record_identity"] -->|"拥有多个版本"| V
    I -->|"指向已确认的当前版本"| V
    V --> D["四类明细表"]
    D --> A["资产多 IP 索引 asset_ip"]
```

- **批次视图**按原始行统计读取、发布、带警告发布、隔离、重复。发布和重复行可查看对应的标准内容。
- **当前业务视图**按来源和业务键查询已确认的最新版本。当前版本必须已通过质量检查及版本优先级判定。
- **历史视图**保留标准记录各版本及出现在哪些批次。批次记录中的处置状态、原始行和规则版本属于当次运行，不能由当前版本覆盖。

## 2. 来源、批次与质量表

| 表 | 字段及类型 | 约束与索引 |
| --- | --- | --- |
| `data_source` | `source_id text`、`entity_type text`、`display_name text`、`enabled boolean` | 主键 `source_id`。初始化八个现有来源：天穹 1、天穹 2、ISOP、四种资产来源和漏洞扫描。 |
| `ingest_batch` | `batch_id uuid`、`source_id text`、`input_kind text`、`original_name text`、`original_ref text`、`original_sha256 text`、`input_parameters jsonb`、`rule_version text`、`status text`、`started_at timestamptz`、`finished_at timestamptz`、`records_read bigint`、`published_count bigint`、`warning_count bigint`、`isolated_count bigint`、`duplicate_count bigint`、`report_details jsonb` | 主键 `batch_id`，外键 `source_id`。索引 `(source_id, started_at)`。完成批次的读取量等于四种处置数量之和。失败与暂停原因放 `report_details`，缺失及新增列也保留在此。 |
| `batch_row` | `batch_row_id bigint`、`batch_id uuid`、`location_key text`、`locator jsonb`、`disposition text`、`record_id bigint`、`observed_source_version text`、`observed_source_updated_at timestamptz` | 主键 `batch_row_id`，唯一 `(batch_id, location_key)`。外键关联批次及可空的标准版本。索引 `(batch_id, disposition)`、`(record_id)`。隔离行的 `record_id` 为空，其他三类处置必须指向版本。 |
| `quality_issue` | `issue_id bigint`、`batch_row_id bigint`、`issue_order integer`、`rule_code text`、`field_name text`、`reason text` | 主键 `issue_id`，外键 `batch_row_id`，唯一 `(batch_row_id, issue_order)`。索引 `(rule_code)`。一个原始行可以命中多个规则。 |

`locator` 保留现有字段。CSV 保存 `csv_record` 和 `line_start`，Excel 保存 `sheet` 和 `row`。 `location_key` 由规范化的定位内容生成，同一批同一原始行只登记一次。API 接入后可使用响应页引用和页内序号。 `disposition` 采用现有值 `published`、`published_with_warning`、`isolated`、`duplicate`。质量问题数按 `quality_issue` 统计，隔离数按 `batch_row` 统计。

## 3. 业务身份与标准版本表

| 表 | 字段及类型 | 约束与索引 |
| --- | --- | --- |
| `record_identity` | `identity_id bigint`、`source_id text`、`entity_type text`、`business_key text`、`current_record_id bigint`、`created_at timestamptz` | 主键 `identity_id`，唯一 `(source_id, entity_type, business_key)`。当前版本可为空。复合外键 `(identity_id, current_record_id)` 保证当前指针属于同一身份。 |
| `record_version` | `record_id bigint`、`identity_id bigint`、`content_hash text`、`payload jsonb`、`first_batch_id uuid`、`first_rule_version text`、`status text`、`created_at timestamptz` | 主键 `record_id`，唯一 `(identity_id, content_hash)` 及 `(identity_id, record_id)`。外键关联身份与首次发布批次。索引 `(identity_id, created_at)`。 |

`payload` 保留现有标准 JSON 的完整字段。四类业务表从中提取常用查询列，版本及业务表在同一事务写入。`content_hash` 对规范化业务内容计算，排除批次号、原始行、漏洞导出序号等追溯字段。对只改变顺序的资产 IP 列表按规范化地址集合比较。遇到哈希相同的候选时核对参与比较的内容。

`record_version.status` 表示跨批次复核状态，可取 `accepted`、`pending_review`、`rejected`。当前指针只允许引用已确认版本，由写入事务负责校验。来源版本与时间记在 `batch_row`，便于表示同一内容再次出现，例如工单状态从 A 变 B 再变回 A。当前指针更新比较的是**当前已应用观测**和新观测，因此实现时还需在 `record_identity` 保存可空的 `current_observation_id bigint`，并校验它指向当前版本对应的 `batch_row`。

### 3.1 业务键

| 对象 | 第一阶段键 | 含义 |
| --- | --- | --- |
| 告警 | 来源＋`alert_id` | 天穹 1、天穹 2 共用标准告警模型和 `alert` 表。ID 使用文本。来源标识供追溯，在跨实例唯一性确认前用于防止同号误合并。 |
| 工单 | 来源＋`work_order_id` | 标准工单自身的身份。其告警引用用于关联查询。 |
| 漏洞发现 | 来源＋`finding_id` | CVE 等公开编号用于归类。每个扫描发现独立保存。 |
| 云域名 | 来源＋规范化 `domain` | 按当前已发布结果回填。带端口记录继续遵循现有质量判定，后续规则变更经确认后重跑。 |
| 主机资产 | 有可信稳定来源编号时用来源＋编号，否则用来源＋规范化 IP 集合 | 来源编号和 IP 集合键带类型前缀。单个 IP 只负责候选查找。IP 集合变化且无稳定来源编号时，保留为候选身份待确认。 |

## 4. 四类标准业务表

天穹 1 和天穹 2 生成的是同类告警。原字段的差异来自设备及其解析配置。接入时将语义相同的字段映射到同一标准列，来源未提供的字段留空，设备特有字段保留在版本的 `payload`，设备和解析来源信息随记录保留以供追溯。两个入口统一写入 `alert` 表。

四张表均以 `record_id bigint` 作主键和指向 `record_version` 的外键。写入适配器按对象类型只创建对应明细行。表内时间统一遵循本节的精度约定。

| 表 | 建议独立查询列 | 第一版索引 |
| --- | --- | --- |
| `alert` | `alert_id text`、`rule_id text`、`alert_name text`、`alert_severity text`、`alert_type text`、`event_count bigint`、`source_ip inet`、`destination_ip inet`、`source_port integer`、`destination_port integer`、`collected_at timestamptz`、`raw_event_ids text[]` | `alert_id`、`collected_at`、`rule_id`；端口范围为 0–65535。 |
| `work_order` | `work_order_id text`、`alert_id text`、`alert_source_system text`、`title text`、`work_order_status text`、`work_order_severity text`、`source_ip inet`、`destination_ip inet`、`opened_at timestamptz`、`closed_at timestamptz`、`assessment jsonb` | `work_order_id`、`(alert_source_system, alert_id)`、`(work_order_status, opened_at)`。 |
| `asset` | `source_asset_id text`、`asset_type text`、`domain text`、`service_port integer`、`asset_name text`、`business_system text`、`region text`、`cloud_account text`、`network_scope text`、`asset_importance text`、`asset_status text` | `source_asset_id`、`domain`、`business_system`。网络范围未知时留空。 |
| `asset_ip` | `asset_record_id bigint`、`ip inet` | 主键 `(asset_record_id, ip)`，外键至 `asset.record_id`，反向索引 `(ip, asset_record_id)`。共享 IP 可返回多个候选。 |
| `vulnerability_finding` | `finding_id text`、`title text`、`vulnerability_severity text`、`finding_status text`、`cve_ids text[]`、`affected_ips inet[]`、`scan_target_raw text`、`first_seen_at timestamptz`、`last_seen_at timestamptz`、`evidence_ref jsonb` | `finding_id`、`(finding_status, last_seen_at)`。证据引用绑定原始批次、原始行及字段。 |

对于已知时区和时刻的时间，写入 `timestamptz`。日期精度或无时区的值在 `payload` 保留来源表达，可检索的时区列保持空值，质量问题记录具体原因。需要按纯日期统计时单独增加日期投影，并声明分母与统计口径。

工单通过告警引用执行查询，目标缺失时可继续发布。后续如果需要人工确认关联、保存多个资产候选或固定关联快照，再建立独立关系表，记录主客体标识、依据、置信状态和有效时间。

## 5. 回填与在线写入

1. **登记批次。** 读取 `report.json`，保存源批次 UUID、输入文件引用、统计及规则版本。计算原件哈希。
2. **登记发布和重复行。** 从四类 `standard_*.jsonl` 读取 `data` 及 `metadata.original_records`。按版本写入标准表，按定位拆出各个原始行。标准记录的主行沿用其发布状态，其余原始行按异常明细中的 `duplicate` 状态登记。
3. **登记隔离和质量问题。** 从 `issues.jsonl` 按定位归并质量规则。将隔离行补入 `batch_row` 并关联问题，保持标准版本外键为空。暂停批次只登记报告和原始引用，无法恢复的部分明细明确标注。
4. **确定当前版本。** 同主键内容相同则只补来源。可信版本或更新时间明确较新时更新当前指针。旧版本保留历史。仅有上传时间或证据不足时，保留候选版本待复核。首次入库且无版本冲突的已发布记录可建立当前视图。
5. **提交并核对。** 每批在事务中写入版本、明细、行处置、质量问题和批次最终状态，并核对统计。同一批次重试按 `batch_id`、行定位唯一约束及版本唯一键幂等。并发更新同一身份时锁定身份行并复查已应用观测，避免旧记录覆盖新版。

本地批次回填完成后，工作台新批次可调用同一写入服务。以后接 API，在批次发布成功后提交来源检查点；失败时复用原批次或按同一幂等键重放。跨批次自动更新依赖甲方确认来源版本排序。

## 6. 验收与范围

| 验收场景 | 预期结果 |
| --- | --- |
| 回填告警、工单、资产、漏洞四类现有批次 | 数据库行处置统计与原 `report.json` 一致，原件链接能打开对应文件。 |
| 导入一组带警告、隔离和重复的原始行 | 带警告行可查标准结果，隔离行可查原因和原始行，重复行可追溯到保留的版本。 |
| 回填同一批次两次，或插入中途失败后重试 | 完成统计一致，同一原始定位和内容版本各保留一份。 |
| 工单从跟进中更新到关闭，随后旧版晚到 | 当前版本仍是已确认的关闭记录，可回看旧版本及原始观测。 |
| 同一 IP 查到多台主机，或者工单引用的告警暂未到齐 | 查询返回候选或待匹配状态，原标准数据可独立使用。 |
| 规则调整后重跑原始数据 | 新批次引用同一原件并绑定新版规则，可比对产物，当前版本按发布确认规则变更。 |

本阶段交付标准业务库、查询和回填设计。知识库、训练数据集与工单假阳筛选结果作为后续独立的数据产物，复用本方案的身份、版本和证据引用。
