"""Fast streaming OOXML (.xlsx) workbook writer for flat vendor reports."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import math
import re
import shutil
from tempfile import SpooledTemporaryFile
from typing import Any, BinaryIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from openpyxl.styles import Alignment, Border, Font, PatternFill, Protection
from openpyxl.utils import get_column_letter
from openpyxl.utils.indexed_list import IndexedList
from openpyxl.writer.theme import theme_xml

from fwmigrate.native_runtime import feature_enabled, load_extension

_fast_xlsx_native = load_extension(
    "fwmigrate.source_reporting._fast_xlsx_native", feature="excel_rows"
)
_excel_batch_enabled = feature_enabled("excel_batch")


_COL_LETTERS: tuple[str, ...] = ("", *(get_column_letter(i) for i in range(1, 257)))
_CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
_RANGE_REF_RE = re.compile(r"^([A-Za-z]+)(\d+):([A-Za-z]+)(\d+)$")

_BUILTIN_NUM_FMTS = {
    "General": 0,
    "0": 1,
    "0.00": 2,
    "#,##0": 3,
    "#,##0.00": 4,
    "0%": 9,
    "0.00%": 10,
    "0.00E+00": 11,
    "# ?/?": 12,
    "# ??/??": 13,
    "mm-dd-yy": 14,
    "d-mmm-yy": 15,
    "d-mmm": 16,
    "mmm-yy": 17,
    "h:mm AM/PM": 18,
    "h:mm:ss AM/PM": 19,
    "h:mm": 20,
    "h:mm:ss": 21,
    "m/d/yy h:mm": 22,
    "#,##0 ;(#,##0)": 37,
    "#,##0 ;[Red](#,##0)": 38,
    "#,##0.00;(#,##0.00)": 39,
    "#,##0.00;[Red](#,##0.00)": 40,
    "mm:ss": 45,
    "[h]:mm:ss": 46,
    "mmss.0": 47,
    "##0.0E+0": 48,
    "@": 49,
}

_STATIC_THEME_XML_BYTES: bytes = (
    theme_xml.encode("utf-8") if isinstance(theme_xml, str) else theme_xml
)


def _col_letter(index: int) -> str:
    if index < len(_COL_LETTERS):
        return _COL_LETTERS[index]
    return get_column_letter(index)


def _col_index(letters: str) -> int:
    result = 0
    for ch in letters.upper():
        result = result * 26 + (ord(ch) - 64)
    return result


def _xml_text(value: str) -> str:
    if "&" in value or "<" in value or ">" in value:
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return value


def _xml_attr(value: str) -> str:
    if "&" in value or "<" in value or ">" in value or '"' in value:
        return (
            value.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
    return value


def _abs_range(ref: str) -> str:
    m = _RANGE_REF_RE.match(ref.strip())
    if not m:
        return ref
    c1, r1, c2, r2 = m.groups()
    return f"${c1.upper()}${r1}:${c2.upper()}${r2}"


def _color_rgb(color: Any) -> str | None:
    if color is None:
        return None
    ctype = getattr(color, "type", None)
    if ctype == "rgb":
        rgb = getattr(color, "rgb", None)
        if isinstance(rgb, str) and len(rgb) in (6, 8):
            return ("00" + rgb) if len(rgb) == 6 else rgb
    return None


def _font_key(font: Any) -> tuple[Any, ...] | None:
    if font is None:
        return None
    name = getattr(font, "name", None)
    sz = getattr(font, "sz", None)
    bold = bool(getattr(font, "bold", False))
    italic = bool(getattr(font, "italic", False))
    underline = getattr(font, "underline", None)
    rgb = _color_rgb(getattr(font, "color", None))
    if not (name or sz is not None or bold or italic or underline or rgb):
        return None
    return (name, sz, bold, italic, underline, rgb)


def _fill_key(fill: Any) -> tuple[Any, ...] | None:
    if fill is None:
        return None
    ftype = getattr(fill, "fill_type", None)
    if not ftype:
        return None
    fg = _color_rgb(getattr(fill, "fgColor", None))
    bg = _color_rgb(getattr(fill, "bgColor", None))
    return (ftype, fg, bg)


def _side_key(side: Any) -> tuple[Any, ...] | None:
    if side is None:
        return None
    style = getattr(side, "style", None)
    if not style:
        return None
    return (style, _color_rgb(getattr(side, "color", None)))


def _border_key(border: Any) -> tuple[Any, ...] | None:
    if border is None:
        return None
    left = _side_key(getattr(border, "left", None))
    right = _side_key(getattr(border, "right", None))
    top = _side_key(getattr(border, "top", None))
    bottom = _side_key(getattr(border, "bottom", None))
    if not (left or right or top or bottom):
        return None
    return (left, right, top, bottom)


def _alignment_key(alignment: Any) -> tuple[Any, ...] | None:
    if alignment is None:
        return None
    horiz = getattr(alignment, "horizontal", None)
    vert = getattr(alignment, "vertical", None)
    wrap = bool(getattr(alignment, "wrap_text", False))
    if not (horiz or vert or wrap):
        return None
    return (horiz, vert, wrap)


class FastCell:
    """Lightweight streaming cell supporting direct style_id or openpyxl styles."""

    __slots__ = (
        "value",
        "data_type",
        "style_id",
        "font",
        "fill",
        "border",
        "alignment",
        "number_format",
        "hyperlink",
    )

    def __init__(
        self,
        value: Any,
        *,
        data_type: str | None = None,
        style_id: int | None = None,
        font: Any = None,
        fill: Any = None,
        border: Any = None,
        alignment: Any = None,
        number_format: str | None = None,
        hyperlink: str | None = None,
    ) -> None:
        self.value = value
        self.data_type = data_type
        self.style_id = style_id
        self.font = font
        self.fill = fill
        self.border = border
        self.alignment = alignment
        self.number_format = number_format
        self.hyperlink = hyperlink


class _StyleRegistry:
    """Deduplicates cell styles and serializes OOXML xl/styles.xml."""

    def __init__(self) -> None:
        self._num_fmts: dict[str, int] = {}
        self._custom_num_fmts: list[tuple[int, str]] = []
        self._fonts: dict[tuple[Any, ...], int] = {}
        self._font_list: list[tuple[Any, ...]] = []
        self._fills: dict[tuple[Any, ...], int] = {}
        self._fill_list: list[tuple[Any, ...]] = []
        self._borders: dict[tuple[Any, ...], int] = {}
        self._border_list: list[tuple[Any, ...]] = []
        # xf tuple: (num_fmt_id, font_id, fill_id, border_id, align_key)
        self._xfs: dict[tuple[int, int, int, int, tuple[Any, ...] | None], int] = {
            (0, 0, 0, 0, None): 0,
        }
        self._xf_list: list[tuple[int, int, int, int, tuple[Any, ...] | None]] = [
            (0, 0, 0, 0, None),
        ]
        # Pre-register body wrap style at index 1 for O(1) readable_report_row usage.
        self.body_wrap_style_id = self.register_raw(
            alignment_key=(None, "top", True),
        )

    def register_raw(
        self,
        *,
        num_fmt: str | None = None,
        font_key: tuple[Any, ...] | None = None,
        fill_key: tuple[Any, ...] | None = None,
        border_key: tuple[Any, ...] | None = None,
        alignment_key: tuple[Any, ...] | None = None,
    ) -> int:
        if not num_fmt or num_fmt == "General":
            num_fmt_id = 0
        elif num_fmt in _BUILTIN_NUM_FMTS:
            num_fmt_id = _BUILTIN_NUM_FMTS[num_fmt]
        else:
            num_fmt_id = self._num_fmts.get(num_fmt)
            if num_fmt_id is None:
                num_fmt_id = 164 + len(self._custom_num_fmts)
                self._num_fmts[num_fmt] = num_fmt_id
                self._custom_num_fmts.append((num_fmt_id, num_fmt))

        if font_key is None:
            font_id = 0
        else:
            font_id = self._fonts.get(font_key)
            if font_id is None:
                font_id = 1 + len(self._font_list)
                self._fonts[font_key] = font_id
                self._font_list.append(font_key)

        if fill_key is None:
            fill_id = 0
        else:
            fill_id = self._fills.get(fill_key)
            if fill_id is None:
                # Indices 0 and 1 are reserved for OOXML mandatory 'none' and 'gray125'.
                fill_id = 2 + len(self._fill_list)
                self._fills[fill_key] = fill_id
                self._fill_list.append(fill_key)

        if border_key is None:
            border_id = 0
        else:
            border_id = self._borders.get(border_key)
            if border_id is None:
                border_id = 1 + len(self._border_list)
                self._borders[border_key] = border_id
                self._border_list.append(border_key)

        xf = (num_fmt_id, font_id, fill_id, border_id, alignment_key)
        xf_id = self._xfs.get(xf)
        if xf_id is None:
            xf_id = len(self._xf_list)
            self._xfs[xf] = xf_id
            self._xf_list.append(xf)
        return xf_id

    def register_cell(self, cell: Any) -> int:
        style_id = getattr(cell, "style_id", None)
        if style_id is not None:
            return style_id
        has_style = getattr(cell, "has_style", True)
        if not has_style:
            return 0
        return self.register_raw(
            num_fmt=getattr(cell, "number_format", None),
            font_key=_font_key(getattr(cell, "font", None)),
            fill_key=_fill_key(getattr(cell, "fill", None)),
            border_key=_border_key(getattr(cell, "border", None)),
            alignment_key=_alignment_key(getattr(cell, "alignment", None)),
        )

    def to_xml(self) -> bytes:
        parts: list[str] = [
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        ]
        parts.append(f'<numFmts count="{len(self._custom_num_fmts)}">')
        for fmt_id, fmt_code in self._custom_num_fmts:
            parts.append(f'<numFmt numFmtId="{fmt_id}" formatCode="{_xml_attr(fmt_code)}"/>')
        parts.append("</numFmts>")

        parts.append(f'<fonts count="{1 + len(self._font_list)}">')
        parts.append('<font><name val="Calibri"/><family val="2"/><color theme="1"/><sz val="11"/><scheme val="minor"/></font>')
        for name, sz, bold, italic, underline, rgb in self._font_list:
            f = ["<font>"]
            if bold:
                f.append("<b/>")
            if italic:
                f.append("<i/>")
            if underline:
                f.append(f'<u val="{_xml_attr(str(underline))}"/>')
            if sz is not None:
                sz_str = str(int(sz)) if sz == int(sz) else str(sz)
                f.append(f'<sz val="{sz_str}"/>')
            if rgb:
                f.append(f'<color rgb="{rgb}"/>')
            if name:
                f.append(f'<name val="{_xml_attr(str(name))}"/>')
            f.append("</font>")
            parts.append("".join(f))
        parts.append("</fonts>")

        parts.append(f'<fills count="{2 + len(self._fill_list)}">')
        parts.append('<fill><patternFill/></fill><fill><patternFill patternType="gray125"/></fill>')
        for ftype, fg, bg in self._fill_list:
            fl = [f'<fill><patternFill patternType="{_xml_attr(str(ftype))}">']
            if fg:
                fl.append(f'<fgColor rgb="{fg}"/>')
            if bg:
                fl.append(f'<bgColor rgb="{bg}"/>')
            fl.append("</patternFill></fill>")
            parts.append("".join(fl))
        parts.append("</fills>")

        parts.append(f'<borders count="{1 + len(self._border_list)}">')
        parts.append("<border><left/><right/><top/><bottom/><diagonal/></border>")
        for left, right, top, bottom in self._border_list:
            b = ["<border>"]
            for tag, side in (("left", left), ("right", right), ("top", top), ("bottom", bottom)):
                if side is None:
                    b.append(f"<{tag}/>")
                else:
                    style, rgb = side
                    if rgb:
                        b.append(f'<{tag} style="{_xml_attr(str(style))}"><color rgb="{rgb}"/></{tag}>')
                    else:
                        b.append(f'<{tag} style="{_xml_attr(str(style))}"/>')
            b.append("<diagonal/></border>")
            parts.append("".join(b))
        parts.append("</borders>")

        parts.append('<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>')
        parts.append(f'<cellXfs count="{len(self._xf_list)}">')
        for num_fmt_id, font_id, fill_id, border_id, align in self._xf_list:
            attrs = [
                f'numFmtId="{num_fmt_id}"',
                f'fontId="{font_id}"',
                f'fillId="{fill_id}"',
                f'borderId="{border_id}"',
                'xfId="0"',
            ]
            if num_fmt_id:
                attrs.append('applyNumberFormat="1"')
            if font_id:
                attrs.append('applyFont="1"')
            if fill_id:
                attrs.append('applyFill="1"')
            if border_id:
                attrs.append('applyBorder="1"')
            if align is not None:
                attrs.append('applyAlignment="1"')
                horiz, vert, wrap = align
                a_attrs = []
                if horiz:
                    a_attrs.append(f'horizontal="{_xml_attr(str(horiz))}"')
                if vert:
                    a_attrs.append(f'vertical="{_xml_attr(str(vert))}"')
                if wrap:
                    a_attrs.append('wrapText="1"')
                parts.append(f'<xf {" ".join(attrs)}><alignment {" ".join(a_attrs)}/></xf>')
            else:
                parts.append(f'<xf {" ".join(attrs)}/>')
        parts.append("</cellXfs>")
        parts.append('<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0" hidden="0"/></cellStyles>')
        parts.append('<tableStyles count="0" defaultTableStyle="TableStyleMedium9" defaultPivotStyle="PivotStyleLight16"/>')
        parts.append("</styleSheet>")
        return "".join(parts).encode("utf-8")


class _ColDimension:
    __slots__ = ("width", "hidden")

    def __init__(self) -> None:
        self.width: float = 13
        self.hidden: bool = False


class _RowDimension:
    __slots__ = ("height", "outlineLevel")

    def __init__(self) -> None:
        self.height: float | None = None
        self.outlineLevel: int | None = None


class _SheetView:
    __slots__ = ("showGridLines", "zoomScale")

    def __init__(self) -> None:
        self.showGridLines: bool = True
        self.zoomScale: int | None = None


class _SheetFormat:
    __slots__ = ("defaultRowHeight", "defaultColWidth")

    def __init__(self) -> None:
        self.defaultRowHeight: float | None = None
        self.defaultColWidth: float | None = None


class _PageSetUpPr:
    __slots__ = ("fitToPage",)

    def __init__(self) -> None:
        self.fitToPage: bool = False


class _SheetProperties:
    __slots__ = ("pageSetUpPr", "tabColor")

    def __init__(self) -> None:
        self.pageSetUpPr = _PageSetUpPr()
        self.tabColor: str | None = None


class _PageSetup:
    __slots__ = ("orientation", "paperSize", "fitToWidth", "fitToHeight")

    def __init__(self) -> None:
        self.orientation: str | None = None
        self.paperSize: int | None = None
        self.fitToWidth: int | None = None
        self.fitToHeight: int | None = None


class _PrintOptions:
    __slots__ = ("horizontalCentered",)

    def __init__(self) -> None:
        self.horizontalCentered: bool = False


class _AutoFilter:
    __slots__ = ("ref",)

    def __init__(self) -> None:
        self.ref: str | None = None


class _MergedCells:
    __slots__ = ("ranges",)

    def __init__(self) -> None:
        self.ranges: list[str] = []

    def add(self, ref: str) -> None:
        self.ranges.append(ref)


class _WorkbookProperties:
    __slots__ = ("modified",)

    def __init__(self) -> None:
        self.modified: datetime | None = None


class FastWorksheet:
    """Write-only streaming worksheet backing FastStreamWorkbook."""

    encoding = "utf-8"

    def __init__(self, parent: FastStreamWorkbook, title: str) -> None:
        self.parent = parent
        self.title = title
        self.closed = False
        self.sheet_view = _SheetView()
        self.sheet_format = _SheetFormat()
        self.sheet_properties = _SheetProperties()
        self.page_setup = _PageSetup()
        self.print_options = _PrintOptions()
        self.print_area: str | None = None
        self.freeze_panes: str | None = None
        self.auto_filter = _AutoFilter()
        self.merged_cells = _MergedCells()
        self.column_dimensions: dict[str, _ColDimension] = defaultdict(_ColDimension)
        self.row_dimensions: dict[int, _RowDimension] = defaultdict(_RowDimension)
        self._row_num = 0
        self._rows_file: SpooledTemporaryFile[bytes] | None = SpooledTemporaryFile(
            max_size=4 * 1024 * 1024, mode="w+b"
        )
        self._hyperlinks: list[tuple[str, str]] = []
        self._pending_batch: list[tuple[int, str, Any]] = []
        self._batch_size = 1024

    def flush_batch(self) -> None:
        if not self._pending_batch or self._rows_file is None:
            return
        batch = self._pending_batch
        self._pending_batch = []
        self._rows_file.write(
            _fast_xlsx_native.serialize_rows_batch(
                batch,
                FastCell,
                self.parent._styles.register_cell,
                self._hyperlinks,
            )
        )

    def append(self, values: Any) -> None:
        if self.closed or self._rows_file is None:
            raise ValueError("Cannot append to a closed worksheet")
        row_num = self._row_num + 1
        self._row_num = row_num
        row_str = str(row_num)

        rdim = self.row_dimensions.pop(row_num, None)
        if rdim is None:
            row_open = f'<row r="{row_str}">'
        else:
            attrs = [f'r="{row_str}"']
            if rdim.outlineLevel:
                attrs.append(f'outlineLevel="{int(rdim.outlineLevel)}"')
            if rdim.height is not None:
                h = rdim.height
                h_str = str(int(h)) if h == int(h) else str(h)
                attrs.append(f'ht="{h_str}" customHeight="1"')
            row_open = f'<row {" ".join(attrs)}>'

        register_cell = self.parent._styles.register_cell
        hyperlinks = self._hyperlinks

        if _fast_xlsx_native is not None:
            if _excel_batch_enabled and hasattr(_fast_xlsx_native, "serialize_rows_batch"):
                row_vals = values if isinstance(values, tuple) else tuple(values)
                self._pending_batch.append((row_num, row_open, row_vals))
                if len(self._pending_batch) >= self._batch_size:
                    self.flush_batch()
                return
            self._rows_file.write(
                _fast_xlsx_native.serialize_row(
                    row_num,
                    row_open,
                    values,
                    FastCell,
                    register_cell,
                    hyperlinks,
                )
            )
            return

        row_parts = [row_open]

        for col_idx, item in enumerate(values, 1):
            if item is None:
                continue
            itype = type(item)
            if itype is str:
                if item:
                    coord = _col_letter(col_idx) + row_str
                    space = ' xml:space="preserve"' if (item[0] in " \t\r\n" or item[-1] in " \t\r\n") else ""
                    row_parts.append(f'<c r="{coord}" t="inlineStr"><is><t{space}>{_xml_text(item)}</t></is></c>')
                continue
            if itype is int:
                row_parts.append(f'<c r="{_col_letter(col_idx)}{row_str}" t="n"><v>{item}</v></c>')
                continue
            if itype is bool:
                row_parts.append(f'<c r="{_col_letter(col_idx)}{row_str}" t="b"><v>{"1" if item else "0"}</v></c>')
                continue
            if itype is float:
                coord = _col_letter(col_idx) + row_str
                if math.isnan(item) or math.isinf(item):
                    row_parts.append(f'<c r="{coord}" t="inlineStr"><is><t>{item}</t></is></c>')
                else:
                    row_parts.append(f'<c r="{coord}" t="n"><v>{item}</v></c>')
                continue

            # Styled / wrapped / cell object (FastCell or openpyxl WriteOnlyCell)
            if itype is FastCell or hasattr(item, "value"):
                val = item.value
                style_id = register_cell(item)
                hl = getattr(item, "hyperlink", None)
                coord = _col_letter(col_idx) + row_str
                if hl:
                    target = hl if isinstance(hl, str) else (getattr(hl, "target", None) or getattr(hl, "location", None) or "")
                    if target:
                        hyperlinks.append((coord, target))
                s_attr = f' s="{style_id}"' if style_id else ""
                if val is None:
                    if style_id:
                        row_parts.append(f'<c r="{coord}"{s_attr}/>')
                    continue
                vtype = type(val)
                if vtype is str or isinstance(val, str):
                    if val:
                        space = ' xml:space="preserve"' if (val[0] in " \t\r\n" or val[-1] in " \t\r\n") else ""
                        row_parts.append(f'<c r="{coord}"{s_attr} t="inlineStr"><is><t{space}>{_xml_text(val)}</t></is></c>')
                    elif style_id:
                        row_parts.append(f'<c r="{coord}"{s_attr}/>')
                elif vtype is bool:
                    row_parts.append(f'<c r="{coord}"{s_attr} t="b"><v>{"1" if val else "0"}</v></c>')
                elif vtype is int:
                    row_parts.append(f'<c r="{coord}"{s_attr} t="n"><v>{val}</v></c>')
                elif vtype is float:
                    if math.isnan(val) or math.isinf(val):
                        row_parts.append(f'<c r="{coord}"{s_attr} t="inlineStr"><is><t>{val}</t></is></c>')
                    else:
                        row_parts.append(f'<c r="{coord}"{s_attr} t="n"><v>{val}</v></c>')
                else:
                    text = str(val)
                    space = ' xml:space="preserve"' if (text and (text[0] in " \t\r\n" or text[-1] in " \t\r\n")) else ""
                    row_parts.append(f'<c r="{coord}"{s_attr} t="inlineStr"><is><t{space}>{_xml_text(text)}</t></is></c>')
                continue

            # Fallback scalar/object
            text = str(item)
            coord = _col_letter(col_idx) + row_str
            space = ' xml:space="preserve"' if (text and (text[0] in " \t\r\n" or text[-1] in " \t\r\n")) else ""
            row_parts.append(f'<c r="{coord}" t="inlineStr"><is><t{space}>{_xml_text(text)}</t></is></c>')

        row_parts.append("</row>")
        self._rows_file.write("".join(row_parts).encode("utf-8"))

    def close(self) -> None:
        if not self.closed:
            self.flush_batch()
        self.closed = True
        if self._rows_file is not None:
            try:
                self._rows_file.close()
            finally:
                self._rows_file = None


class FastStreamWorkbook:
    """Drop-in streaming replacement for openpyxl Workbook(write_only=True)."""

    write_only = True
    iso_dates = False
    encoding = "utf-8"

    def __init__(self) -> None:
        self.worksheets: list[FastWorksheet] = []
        self._sheets_by_title: dict[str, FastWorksheet] = {}
        self.properties = _WorkbookProperties()
        self._styles = _StyleRegistry()
        # Compatibility collections for openpyxl WriteOnlyCell / StyleDescriptor.
        self._fonts = IndexedList([Font()])
        self._fills = IndexedList([PatternFill(), PatternFill("gray125")])
        self._borders = IndexedList([Border()])
        self._alignments = IndexedList([Alignment()])
        self._number_formats = IndexedList(["General"])
        self._protections = IndexedList([Protection()])

    @property
    def body_wrap_style_id(self) -> int:
        return self._styles.body_wrap_style_id

    @property
    def sheetnames(self) -> list[str]:
        return [sheet.title for sheet in self.worksheets]

    def create_sheet(self, title: str, index: int | None = None) -> FastWorksheet:
        unique = title
        if unique in self._sheets_by_title:
            suffix = 1
            while f"{title}{suffix}" in self._sheets_by_title:
                suffix += 1
            unique = f"{title}{suffix}"
        sheet = FastWorksheet(self, unique)
        if index is None:
            self.worksheets.append(sheet)
        else:
            self.worksheets.insert(index, sheet)
        self._sheets_by_title[unique] = sheet
        return sheet

    def __getitem__(self, title: str) -> FastWorksheet:
        return self._sheets_by_title[title]

    def save(self, output: BinaryIO | Path | str) -> None:
        self.properties.modified = datetime.now(timezone.utc).replace(tzinfo=None)
        with ZipFile(output, "w", ZIP_DEFLATED, allowZip64=True, compresslevel=1) as archive:
            FastExcelWriter(self, archive).save()

    def close(self) -> None:
        for sheet in self.worksheets:
            sheet.close()


class FastExcelWriter:
    """Serializes a FastStreamWorkbook directly into an open ZipFile."""

    def __init__(self, workbook: FastStreamWorkbook, archive: ZipFile) -> None:
        self.workbook = workbook
        self.archive = archive

    def save(self) -> None:
        self._write_metadata()
        self._write_worksheets()
        self.archive.writestr("xl/styles.xml", self.workbook._styles.to_xml())
        self.archive.writestr("xl/theme/theme1.xml", _STATIC_THEME_XML_BYTES)
        self._write_workbook()
        self._write_content_types()

    def _write_metadata(self) -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        mod = (
            self.workbook.properties.modified.strftime("%Y-%m-%dT%H:%M:%SZ")
            if self.workbook.properties.modified is not None
            else now
        )
        self.archive.writestr(
            "_rels/.rels",
            (
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml" Id="rId1"/>'
                '<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/metadata/core-properties" Target="docProps/core.xml" Id="rId2"/>'
                '<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml" Id="rId3"/>'
                "</Relationships>"
            ).encode("utf-8"),
        )
        self.archive.writestr(
            "docProps/app.xml",
            (
                '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                "<Application>Microsoft Excel Compatible / FirewallMigrationTool</Application>"
                "<AppVersion>3.1</AppVersion></Properties>"
            ).encode("utf-8"),
        )
        self.archive.writestr(
            "docProps/core.xml",
            (
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties">'
                '<dc:creator xmlns:dc="http://purl.org/dc/elements/1.1/">fwmigrate</dc:creator>'
                f'<dcterms:created xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="dcterms:W3CDTF">{now}</dcterms:created>'
                f'<dcterms:modified xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="dcterms:W3CDTF">{mod}</dcterms:modified>'
                "</cp:coreProperties>"
            ).encode("utf-8"),
        )

    def _write_worksheets(self) -> None:
        for idx, sheet in enumerate(self.workbook.worksheets, 1):
            self.write_worksheet(sheet, idx)

    def write_worksheet(self, sheet: FastWorksheet, sheet_idx: int) -> None:
        sheet.flush_batch()
        header = self._worksheet_header_xml(sheet)
        footer = self._worksheet_footer_xml(sheet)
        with self.archive.open(f"xl/worksheets/sheet{sheet_idx}.xml", "w") as out:
            out.write(header.encode("utf-8"))
            if sheet._rows_file is not None:
                sheet._rows_file.seek(0)
                shutil.copyfileobj(sheet._rows_file, out, 256 * 1024)
            out.write(footer.encode("utf-8"))
        if sheet._hyperlinks:
            rels = [
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            ]
            for r_idx, (_, target) in enumerate(sheet._hyperlinks, 1):
                rels.append(
                    f'<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
                    f'Target="{_xml_attr(target)}" TargetMode="External" Id="rId{r_idx}"/>'
                )
            rels.append("</Relationships>")
            self.archive.writestr(
                f"xl/worksheets/_rels/sheet{sheet_idx}.xml.rels",
                "".join(rels).encode("utf-8"),
            )
        sheet.close()

    def _worksheet_header_xml(self, sheet: FastWorksheet) -> str:
        parts = ['<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">']
        fit_to_page = ' fitToPage="1"' if sheet.sheet_properties.pageSetUpPr.fitToPage else ""
        tab_color = f'<tabColor rgb="FF{_xml_attr(sheet.sheet_properties.tabColor)}"/>' if sheet.sheet_properties.tabColor else ""
        parts.append(f'<sheetPr>{tab_color}<outlinePr summaryBelow="1" summaryRight="1"/><pageSetUpPr{fit_to_page}/></sheetPr>')

        sv_attrs = ['workbookViewId="0"']
        if sheet.sheet_view.showGridLines is not None:
            sv_attrs.append(f'showGridLines="{"1" if sheet.sheet_view.showGridLines else "0"}"')
        if sheet.sheet_view.zoomScale is not None:
            sv_attrs.append(f'zoomScale="{int(sheet.sheet_view.zoomScale)}"')
        pane_xml = ""
        active_pane = None
        if sheet.freeze_panes:
            m = _CELL_REF_RE.match(sheet.freeze_panes.strip())
            if m:
                col_s, row_s = m.groups()
                x_split = _col_index(col_s) - 1
                y_split = int(row_s) - 1
                if x_split > 0 or y_split > 0:
                    p_attrs = []
                    if x_split > 0:
                        p_attrs.append(f'xSplit="{x_split}"')
                    if y_split > 0:
                        p_attrs.append(f'ySplit="{y_split}"')
                    active_pane = (
                        "bottomRight"
                        if x_split > 0 and y_split > 0
                        else "bottomLeft"
                        if y_split > 0
                        else "topRight"
                    )
                    p_attrs.append(f'topLeftCell="{sheet.freeze_panes.upper()}"')
                    p_attrs.append(f'activePane="{active_pane}"')
                    p_attrs.append('state="frozen"')
                    pane_xml = f'<pane {" ".join(p_attrs)}/>'
        sel_pane = f' pane="{active_pane}"' if active_pane else ""
        parts.append(
            f'<sheetViews><sheetView {" ".join(sv_attrs)}>{pane_xml}'
            f'<selection{sel_pane} activeCell="A1" sqref="A1"/></sheetView></sheetViews>'
        )

        sf_attrs = ['baseColWidth="8"']
        if sheet.sheet_format.defaultColWidth is not None:
            dcw = sheet.sheet_format.defaultColWidth
            sf_attrs.append(f'defaultColWidth="{int(dcw) if dcw == int(dcw) else dcw}"')
        if sheet.sheet_format.defaultRowHeight is not None:
            drh = sheet.sheet_format.defaultRowHeight
            sf_attrs.append(f'defaultRowHeight="{int(drh) if drh == int(drh) else drh}" customHeight="1"')
        else:
            sf_attrs.append('defaultRowHeight="15"')
        parts.append(f'<sheetFormatPr {" ".join(sf_attrs)}/>')

        if sheet.column_dimensions:
            col_entries = sorted(
                ((_col_index(letter), dim) for letter, dim in sheet.column_dimensions.items()),
                key=lambda item: item[0],
            )
            cols_xml = ["<cols>"]
            for col_num, dim in col_entries:
                w = dim.width
                w_str = str(int(w)) if w == int(w) else str(w)
                hidden_attr = ' hidden="1"' if dim.hidden else ""
                cols_xml.append(
                    f'<col{hidden_attr} width="{w_str}" customWidth="1" min="{col_num}" max="{col_num}"/>'
                )
            cols_xml.append("</cols>")
            parts.append("".join(cols_xml))

        parts.append("<sheetData>")
        return "".join(parts)

    def _worksheet_footer_xml(self, sheet: FastWorksheet) -> str:
        parts = ["</sheetData>"]
        if sheet.auto_filter.ref:
            parts.append(f'<autoFilter ref="{_xml_attr(sheet.auto_filter.ref)}"/>')
        if sheet.merged_cells.ranges:
            parts.append(f'<mergeCells count="{len(sheet.merged_cells.ranges)}">')
            for ref in sheet.merged_cells.ranges:
                parts.append(f'<mergeCell ref="{_xml_attr(ref)}"/>')
            parts.append("</mergeCells>")
        if sheet._hyperlinks:
            parts.append("<hyperlinks>")
            for r_idx, (coord, _) in enumerate(sheet._hyperlinks, 1):
                parts.append(
                    f'<hyperlink xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
                    f'ref="{coord}" r:id="rId{r_idx}"/>'
                )
            parts.append("</hyperlinks>")
        if sheet.print_options.horizontalCentered:
            parts.append('<printOptions horizontalCentered="1"/>')
        parts.append('<pageMargins left="0.75" right="0.75" top="1" bottom="1" header="0.5" footer="0.5"/>')
        ps = sheet.page_setup
        ps_attrs = []
        if ps.orientation:
            ps_attrs.append(f'orientation="{_xml_attr(ps.orientation)}"')
        if ps.paperSize is not None:
            ps_attrs.append(f'paperSize="{int(ps.paperSize)}"')
        if ps.fitToHeight is not None:
            ps_attrs.append(f'fitToHeight="{int(ps.fitToHeight)}"')
        if ps.fitToWidth is not None:
            ps_attrs.append(f'fitToWidth="{int(ps.fitToWidth)}"')
        if ps_attrs:
            parts.append(f'<pageSetup {" ".join(ps_attrs)}/>')
        parts.append("</worksheet>")
        return "".join(parts)

    def _write_workbook(self) -> None:
        sheets_xml = []
        rels_xml = []
        defined_names = []
        for idx, sheet in enumerate(self.workbook.worksheets, 1):
            sheets_xml.append(
                f'<sheet xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
                f'name="{_xml_attr(sheet.title)}" sheetId="{idx}" state="visible" r:id="rId{idx}"/>'
            )
            rels_xml.append(
                f'<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                f'Target="/xl/worksheets/sheet{idx}.xml" Id="rId{idx}"/>'
            )
            escaped_title = _xml_text(sheet.title.replace("'", "''"))
            if sheet.print_area:
                defined_names.append(
                    f'<definedName name="_xlnm.Print_Area" localSheetId="{idx - 1}">'
                    f"'{escaped_title}'!{_abs_range(sheet.print_area)}</definedName>"
                )
            if sheet.auto_filter.ref:
                defined_names.append(
                    f'<definedName name="_xlnm._FilterDatabase" localSheetId="{idx - 1}" hidden="1">'
                    f"'{escaped_title}'!{_abs_range(sheet.auto_filter.ref)}</definedName>"
                )
        n_sheets = len(self.workbook.worksheets)
        rels_xml.append(
            f'<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
            f'Target="styles.xml" Id="rId{n_sheets + 1}"/>'
        )
        rels_xml.append(
            f'<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" '
            f'Target="theme/theme1.xml" Id="rId{n_sheets + 2}"/>'
        )
        dn_block = f'<definedNames>{"".join(defined_names)}</definedNames>' if defined_names else ""
        self.archive.writestr(
            "xl/workbook.xml",
            (
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<workbookPr/><workbookProtection/>"
                '<bookViews><workbookView visibility="visible" minimized="0" showHorizontalScroll="1" '
                'showVerticalScroll="1" showSheetTabs="1" tabRatio="600" firstSheet="0" activeTab="0" '
                'autoFilterDateGrouping="1"/></bookViews>'
                f'<sheets>{"".join(sheets_xml)}</sheets>{dn_block}'
                '<calcPr calcId="124519" fullCalcOnLoad="1"/></workbook>'
            ).encode("utf-8"),
        )
        self.archive.writestr(
            "xl/_rels/workbook.xml.rels",
            (
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                f'{"".join(rels_xml)}</Relationships>'
            ).encode("utf-8"),
        )

    def _write_content_types(self) -> None:
        sheet_overrides = "".join(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            for idx in range(1, len(self.workbook.worksheets) + 1)
        )
        self.archive.writestr(
            "[Content_Types].xml",
            (
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                '<Override PartName="/xl/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>'
                '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
                '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
                f"{sheet_overrides}"
                '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                "</Types>"
            ).encode("utf-8"),
        )
