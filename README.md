# 数据治理工作台

步骤 07 的本地前后端项目。前端在浏览器提供文件导入、批次历史和结果下载。Python 后端复用逐类治理脚本，执行字段转换、质量检查和批内去重，按批次写入本地目录。

## 启动

需要 Python 3.10 或更新版本。在项目根目录执行以下命令。

```powershell
python -m pip install -r "治理工具/requirements.txt"
python "治理工具/server.py"
```

在浏览器打开 [本地工作台](http://127.0.0.1:8765)。服务仅监听本机。可使用 `--port` 修改端口，使用 `--output` 指定批次所在目录。默认目录为 `治理工具/batches`，重启后可继续查看已有批次。

## 支持的数据

| 类别 | 来源 | 文件 |
| --- | --- | --- |
| 告警 | 天穹 1 告警（`tq` 导出）、天穹 2 告警（`tianqiong2` 导出） | CSV |
| 工单 | ISOP 安全工单 | XLSX |
| 资产 | 华为云主机、华为云域名、私有云主机、内网主机 | XLSX |
| 漏洞 | 扫描发现 | CSV |

选择来源和文件后开始治理。CSV 支持 UTF-8 和 GB18030。XLSX 含多张工作表时填写要处理的表名。网页文件上传默认上限为 256 MiB，可通过 `python "治理工具/server.py" --max-upload-mib 512` 提高。此参数只控制网页上传。批内去重仍在内存中处理，超大文件需要评估内存占用。

每次上传生成一个批次。成功批次提供标准记录和异常明细（JSONL）、批次报告（JSON）以及原始文件。批次暂停时，报告显示失败规则和原因。行定位记录 CSV 的记录序号和起始行，或 Excel 的工作表与行号。漏洞证明留在原始文件，标准记录仅保存引用。默认批次目录应由操作者按原始数据的访问权限管理。

## 项目入口

- `server.py` 提供本地前端入口和批次 HTTP API。
- `governance/dispatch.py` 维护来源列表，并将导入请求交给对应的治理模块。
- `governance/batch.py` 负责批次校验、去重、隔离和结果发布。`readers.py` 读取 CSV 与 XLSX，`values.py` 负责通用字段转换。
- `governance/sources/` 按告警、工单、资产、漏洞组织各自的字段映射和校验。
- `frontend/` 包含页面、样式、批次交互及独立的规则展示模块。
- 如需单独运行告警、工单或资产批处理，在「治理工具」目录下运行 `python -m governance.sources.alerts --help`、`python -m governance.sources.work_orders --help` 或 `python -m governance.sources.assets --help`。

当前以本地文件试跑为范围。正式存储和甲方 API 增量同步待接口明确后接入。跨对象引用保存在标准记录中，批处理可独立运行。
