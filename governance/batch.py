"""Validate and publish a local governance batch."""
import csv
import json
import shutil
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from uuid import uuid4


RULE_VERSION = "0.1"


class BatchError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code

def issue(rule, field, message):
    return {"rule": rule, "field": field, "reason": message}

def collect_records(header, rows, fields, original_only, identity_column, normalize, group_keys=tuple,
                    *, allow_omitted_trailing_blank=False):
    groups = defaultdict(list)
    isolated = []
    headers = [value.strip() for value in header]
    named = [name for name in headers if name]
    if not named or len(named) != len(set(named)):
        raise BatchError("B02", "表头为空或清理空白后出现同名列")
    if identity_column not in named:
        raise BatchError("B03", f"缺少关键列：{identity_column}")
    new = sorted(set(named) - fields.keys() - original_only)
    absent = sorted(fields.keys() - set(named))
    key = fields[identity_column][0]
    for locator, values in rows:
        if not any(value.strip() for value in values):
            continue
        omitted_blank = (allow_omitted_trailing_blank and len(values) < len(headers)
                         and not any(headers[len(values):]))
        if (len(values) != len(headers) and not omitted_blank) or any(
            value.strip() for column, value in zip(headers, values) if not column
        ):
            raise BatchError("B01", f"记录 {locator} 的列结构与表头不符")
        data, issues, invalid = normalize(dict(zip(headers, values)))
        row = {"locator": locator, "data": data, "issues": issues, "invalid": invalid}
        identity = data[key]
        if identity is None or identity == []:
            issues.append(issue("R01", identity_column, "缺少记录唯一标识"))
            isolated.append(row)
        else:
            groups[group_keys(identity) if isinstance(identity, list) else identity].append(row)
    return groups, isolated, new, absent


def write_jsonl(stream, data):
    stream.write(json.dumps(data, ensure_ascii=False) + "\n")


def publish_records(stage, batch_id, groups, isolated, *, source, key, identity_column, filename,
                    comparable=None):
    counts = Counter()
    issue_counts = Counter()
    with (stage / filename).open("w", encoding="utf-8") as standard, \
         (stage / "issues.jsonl").open("w", encoding="utf-8") as anomalies:
        def record_issues(row, status, extra=None):
            counts[status] += 1
            issues = row["issues"] + ([extra] if extra else [])
            if issues:
                issue_counts.update(item["rule"] for item in issues)
                write_jsonl(anomalies, {
                    "batch_id": batch_id, "source": source, "rule_version": RULE_VERSION,
                    key: row["data"][key], "original_record": row["locator"],
                    "disposition": status, "issues": issues,
                })

        for row in isolated:
            record_issues(row, "isolated")
        for group in groups.values():
            first = group[0]
            first_data = comparable(first["data"]) if comparable else first["data"]
            if any((comparable(row["data"]) if comparable else row["data"]) != first_data
                   or row["invalid"] != first["invalid"] for row in group[1:]):
                for row in group:
                    record_issues(row, "isolated", issue("R03", identity_column, "同一标识存在不同的业务内容或无效原值"))
                continue
            status = "published_with_warning" if first["issues"] else "published"
            record_issues(first, status)
            for row in group[1:]:
                record_issues(row, "duplicate", issue("R02", identity_column, "同批重复记录"))
            data = first["data"]
            if data.get("evidence_ref"):
                data = {**data, "evidence_ref": {**data["evidence_ref"], "original_record": first["locator"]}}
            write_jsonl(standard, {
                "data": data,
                "metadata": {
                    "batch_id": batch_id, "source": source, "rule_version": RULE_VERSION,
                    "disposition": status, "original_records": [row["locator"] for row in group],
                },
            })
    return {key: counts[key] for key in ("published", "published_with_warning", "isolated", "duplicate")}, dict(issue_counts)

def run_batch(source, output, reader, *, archive_suffix, association_checks, source_id, key,
              identity_column, filename, encoding=None, comparable=None):
    output.mkdir(parents=True, exist_ok=True)
    batch_id = uuid4().hex
    destination = output / batch_id
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=output) as directory:
        stage = Path(directory) / batch_id
        stage.mkdir()
        archive = stage / ("original" + archive_suffix)
        report = {"batch_id": batch_id, "source": source_id, "rule_version": RULE_VERSION,
                  "filename": source.name}
        if encoding is not None:
            report["encoding"] = encoding
        try:
            shutil.copyfile(source, archive)
            groups, isolated, new, absent = reader(archive, encoding)
        except (OSError, UnicodeError, LookupError, csv.Error, BatchError) as error:
            report.update(status="paused", rule=getattr(error, "code", "B01"), reason=str(error))
        else:
            counts, issues = publish_records(stage, batch_id, groups, isolated, source=source_id,
                                             key=key, identity_column=identity_column,
                                             filename=filename, comparable=comparable)
            report.update(status="completed", records_read=sum(counts.values()), counts=counts,
                          issue_counts=issues, new_columns=new, absent_columns=absent,
                          association_checks=association_checks)
        (stage / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        stage.rename(destination)
    return destination, report["status"]
