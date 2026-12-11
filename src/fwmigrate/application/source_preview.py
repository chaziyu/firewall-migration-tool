"""Shared presentation operations for lazily requested report sections."""

from fwmigrate.source_reporting.web_report import normalize_web_report


def build_source_preview_section(reporter, analysis, vendor: str, section: str) -> dict:
    if section == 'policies':
        report = normalize_web_report(reporter.build_preview(
            analysis, defer_details=True, include_source_commands=False,
        ), vendor, copy=False)
        return {'rows': report['sections']['policies']}
    if section not in {'addresses', 'source_inventory'}:
        raise ValueError('Unsupported preview section')
    return reporter.build_preview(analysis, detail_section=section, include_source_commands=False)
