"""Filtered object findings and their coverage, independent of configuration exports."""

import csv
from io import BytesIO, StringIO

from fwmigrate.source_reporting.excel_style import excel_safe_value

HEADERS = {
    "duplicates": [
        "Group",
        "Classification",
        "Scope",
        "ID",
        "Name",
        "Value",
        "Kind",
        "Associated interface",
        "Direct",
        "Indirect",
    ],
    "usage": ["Status", "Scope", "ID", "Name", "Value", "Direct", "Indirect", "Direct occurrences"],
    "overlaps": ["Relationship", "Scope", "ID A", "Object A", "Value A", "ID B", "Object B", "Value B"],
}


def _identity(row):
    return [row["object_id"], row["name"], row["normalized_value"]]


def _records(workspace, mode, options, page):
    group = 0
    while True:
        for item in page["results"]:
            if mode == "duplicates":
                group += 1
                for member in item["members"]:
                    yield [
                        group,
                        item["duplicate_kind"],
                        item["scope_id"],
                        *_identity(member),
                        member["address_kind"],
                        member["associated_interface"],
                        member["direct_count"],
                        member["indirect_count"],
                    ]
            elif mode == "overlaps":
                yield [item["relation"], item["scope_id"], *_identity(item["left"]), *_identity(item["right"])]
            else:
                yield [
                    item["usage_status"],
                    item["scope_id"],
                    *_identity(item),
                    item["direct_count"],
                    item["indirect_count"],
                    item["direct_reference_occurrences"],
                ]
        if not page["has_more"]:
            break
        page = workspace.query(mode, options, page["offset"] + page["limit"], 2000, flatten=True)


def export_analysis(workspace, mode, options):
    options = {**options, "parent": "", "focus": "", "uncertain": False}
    page = workspace.query(mode, options, 0, 2000, flatten=True)
    if page["total"] > 1_048_575:
        raise OverflowError("Narrow filters to export at most 1,048,575 results.")
    records = _records(workspace, mode, options, page)
    coverage = [["Analysis coverage", "Value"], *page["coverage"].items()]
    if options["export"] == "csv":
        stream = StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(HEADERS[mode])
        for row in records:
            writer.writerow(map(excel_safe_value, row))
        writer.writerow([])
        writer.writerows(coverage)
        return dict(content=stream.getvalue().encode("utf-8-sig"), mime="text/csv")

    from openpyxl import Workbook

    book = Workbook(write_only=True)
    sheet = book.create_sheet(mode.title())
    sheet.freeze_panes = "A2"
    sheet.append(HEADERS[mode])
    for row in records:
        sheet.append(list(map(excel_safe_value, row)))
    sheet = book.create_sheet("Analysis Coverage")
    for pair in coverage:
        sheet.append(list(pair))
    output = BytesIO()
    book.save(output)
    return dict(
        content=output.getvalue(), mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
