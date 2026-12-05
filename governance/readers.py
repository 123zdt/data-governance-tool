"""Read CSV and XLSX rows with original record locations."""
import csv
import re
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

from .batch import BatchError, collect_records


def read_csv(path, encoding, fields, original_only, identity_column, normalize):
    with path.open(encoding=encoding, newline="") as stream:
        reader = csv.reader(stream, strict=True)
        def located_rows():
            record_number = 1
            while True:
                physical_line = reader.line_num + 1
                values = next(reader, None)
                if values is None:
                    break
                record_number += 1
                yield {"csv_record": record_number, "line_start": physical_line}, values

        return collect_records(next(reader, []), located_rows(), fields, original_only, identity_column, normalize,
                               allow_omitted_trailing_blank=True)

def cell_text(cell):
    value = cell.value
    if value is None:
        return ""
    if type(value) is int and re.fullmatch(r"0{2,}", cell.number_format or ""):
        return str(value).zfill(len(cell.number_format))
    return str(value)


def read_workbook(path, sheet, fields, original_only, identity_column, normalize, group_keys=tuple):
    from openpyxl import load_workbook
    from openpyxl.utils.exceptions import InvalidFileException

    try:
        book = load_workbook(path, read_only=True, data_only=True)
        try:
            if sheet is None and len(book.sheetnames) != 1:
                raise BatchError("B01", "工作簿包含多张表，请用 --sheet 选择工作表")
            name = sheet if sheet is not None else book.sheetnames[0]
            if name not in book.sheetnames:
                raise BatchError("B01", f"找不到工作表：{name}")
            rows = book[name].iter_rows()
            header = [cell_text(cell) for cell in next(rows, ())]
            located = (
                ({"sheet": name, "row": index}, [cell_text(cell) for cell in values])
                for index, values in enumerate(rows, 2)
            )
            return collect_records(header, located, fields, original_only, identity_column,
                                   normalize, group_keys)
        finally:
            book.close()
    except (BadZipFile, InvalidFileException, ParseError, KeyError) as error:
        raise BatchError("B01", "无法解析 XLSX 工作簿") from error
