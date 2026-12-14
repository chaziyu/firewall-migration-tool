"""HTTP endpoints for source reporting, collection, snapshots, and Excel export."""

from __future__ import annotations

import io
import logging
import os
import re
from dataclasses import asdict
from time import perf_counter

from flask import jsonify, request, send_file
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from fwmigrate.collection import CollectionError, CollectionStatus, source_collectors
from fwmigrate.collection.snapshot import MAX_BYTES, make_snapshot, parse_snapshot
from fwmigrate.source_reporting import (
    ExcelExportMetrics,
    ExcelExportProfile,
    ExcelExportUnavailableError,
    SourceReportMetrics,
    XLSX_MIMETYPE,
    source_reporters,
)
from fwmigrate.source_reporting.web_report import normalize_web_report
from fwmigrate.source_reporting.options import ExcelReportLimitError
from fwmigrate.web_support.request_source import SourceCacheExpiredError, analyze_request_source, cache_source_analysis, compute_source_digest
from fwmigrate.web_support.request_controls import limit_export_response, live_device_access_allowed
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import (
    ConfigurationDecodeError,
    SourceSizeError,
    _parse_bool,
    _safe_vendor_filename,
    _timed,
)

_LOGGER = logging.getLogger(__name__)

_FORTIGATE_HEADER_MARKERS = (
    '#config-version=',
    'config system global',
    'config system interface',
    'config system vdom',
    'config vdom',
    'config firewall ',
    'config router ',
)

_JUNIPER_DISPLAY_SET_RE = re.compile(
    r"^set[ \t]+(?:"
    r"system[ \t]+(?:host-name|root-authentication|login|services|name-server|ntp|syslog)"
    r"|security[ \t]+(?:zones|policies|nat|address-book|ike|ipsec|screen|flow|utm|idp|alg)"
    r"|interfaces[ \t]+(?:ge-|xe-|reth|st0|lo0|irb|vlan|ae|fxp)"
    r"|routing-options[ \t]+"
    r"|routing-instances[ \t]+"
    r"|applications[ \t]+"
    r"|chassis[ \t]+"
    r"|groups[ \t]+"
    r"|version[ \t]+"
    r")\b",
    re.IGNORECASE | re.MULTILINE,
)

_JUNIPER_HIERARCHICAL_VERSION_RE = re.compile(
    r"^[ \t]*version[ \t]+\d+\.\d+\S*[ \t]*;",
    re.IGNORECASE | re.MULTILINE,
)

_JUNIPER_HIERARCHICAL_STANZA_RE = re.compile(
    r"^[ \t]*(?:system|security|interfaces|chassis|routing-options|routing-instances"
    r"|applications|policy-options|firewall|protocols|groups)[ \t]*\{",
    re.IGNORECASE | re.MULTILINE,
)

_CISCO_ASA_MARKER_RE = re.compile(
    r"^(?:"
    r"ASA[ \t]+Version[ \t]+\d+"
    r"|object[ \t]+(?:network|service)[ \t]+\S+"
    r"|object-group[ \t]+(?:network|service|protocol|icmp-type)[ \t]+\S+"
    r"|access-list[ \t]+\S+[ \t]+(?:extended|standard|remark)\b"
    r"|access-group[ \t]+\S+[ \t]+(?:in|out)[ \t]+interface\b"
    r"|[ \t]*nameif[ \t]+\S+"
    r"|[ \t]*security-level[ \t]+\d+"
    r"|nat[ \t]+\([^)]+,[^)]+\)[ \t]+"
    r"|tunnel-group[ \t]+\S+[ \t]+(?:type|general-attributes|ipsec-attributes)\b"
    r"|group-policy[ \t]+\S+[ \t]+(?:internal|attributes)\b"
    r"|same-security-traffic[ \t]+permit\b"
    r"|failover[ \t]+lan[ \t]+unit\b"
    r")",
    re.IGNORECASE | re.MULTILINE,
)

_AUTO_DETECT_ERROR_MSG = (
    'Could not auto-detect firewall vendor. Upload a FortiGate (.conf/.cfg/.txt), '
    'Palo Alto PAN-OS (.xml), Check Point (initial/.json/.txt/.cfg), '
    'Cisco ASA (.cfg/.txt/.conf), or Juniper SRX (.set/.txt/.conf) configuration.'
)


class _VendorAutoDetectError(ValueError):
    """Safe, user-facing vendor auto-detection error."""


def _looks_like_juniper_srx(sample: str) -> bool:
    normalized = sample.replace("\r\n", "\n")
    if _JUNIPER_DISPLAY_SET_RE.search(normalized):
        return True
    if _JUNIPER_HIERARCHICAL_VERSION_RE.search(normalized):
        return True
    return (
        "{" in normalized
        and (";" in normalized or "}" in normalized)
        and bool(_JUNIPER_HIERARCHICAL_STANZA_RE.search(normalized))
    )


def _looks_like_cisco_asa(sample: str) -> bool:
    normalized = sample.replace("\r\n", "\n")
    return bool(_CISCO_ASA_MARKER_RE.search(normalized))


def _peek_upload_sample(uploaded, limit: int = 16384) -> str:
    stream = getattr(uploaded, 'stream', None)
    if stream is None or not hasattr(stream, 'read'):
        return ''
    pos = stream.tell() if hasattr(stream, 'tell') else 0
    try:
        raw = stream.read(limit)
        if isinstance(raw, (bytes, bytearray)):
            return raw.decode('utf-8', errors='replace')
        if isinstance(raw, str):
            return raw
        return ''
    finally:
        if hasattr(stream, 'seek'):
            stream.seek(pos)


def _detect_json_vendor(sample: str) -> str | None:
    if '"format"' in sample and 'fwmigrate-collection-snapshot-v1' in sample:
        for vendor_id in ('cisco_ftd', 'checkpoint', 'cisco_asa', 'fortigate', 'palo_alto', 'juniper_srx'):
            if f'"{vendor_id}"' in sample:
                return vendor_id
    if 'cisco-fmc-rest-export-v1' in sample or (
        ('"fmc-rest-api"' in sample or '"cisco-fmc-rest-api"' in sample)
        and any(key in sample for key in ('"access_policies"', '"nat_policies"', '"objects"', '"devices"'))
    ):
        return 'cisco_ftd'
    if 'checkpoint-export-v1' in sample or '"responses"' in sample:
        return 'checkpoint'
    return None


def _detect_source_vendor(uploaded) -> str:
    """Resolve vendor from uploaded content and filename."""
    filename = (getattr(uploaded, 'filename', None) or '').strip()
    basename = os.path.basename(filename).lower()
    if basename.endswith('.xml'):
        return 'palo_alto'
    if basename.endswith('.set'):
        return 'juniper_srx'
    sample = _peek_upload_sample(uploaded)
    stripped_json = sample.lstrip('\ufeff \t\r\n')
    if basename.endswith('.json') or stripped_json.startswith('{'):
        json_vendor = _detect_json_vendor(sample)
        if json_vendor is not None:
            return json_vendor
        if basename.endswith('.json'):
            raise _VendorAutoDetectError(_AUTO_DETECT_ERROR_MSG)
    if basename.endswith(('.conf', '.cfg', '.txt')) or '.' not in basename or basename.startswith('initial'):
        from fwmigrate.vendors.checkpoint.gaia import is_gaia_confd_initial

        if is_gaia_confd_initial(sample):
            return 'checkpoint'
        stripped = sample.lstrip().lower()
        if stripped.startswith('<?xml') or '<config' in stripped[:512]:
            return 'palo_alto'
        if any(marker in stripped for marker in _FORTIGATE_HEADER_MARKERS):
            return 'fortigate'
        if _looks_like_juniper_srx(sample):
            return 'juniper_srx'
        if _looks_like_cisco_asa(sample):
            return 'cisco_asa'
        if any(marker in stripped for marker in ('set interface ', 'set static-route ', 'add rba ')):
            return 'checkpoint'
        if basename.endswith(('.conf', '.cfg', '.txt')):
            return 'fortigate'
    raise _VendorAutoDetectError(_AUTO_DETECT_ERROR_MSG)


def register_source_routes(app, collector_registry=None) -> None:
    def collectors():
        return collector_registry or app.config.get('SOURCE_COLLECTOR_REGISTRY') or source_collectors

    @app.errorhandler(RequestEntityTooLarge)
    def oversized_request(_error):
        return jsonify({'success': False, 'error': 'Source or snapshot exceeds the upload size limit.'}), 413

    @app.errorhandler(SourceSizeError)
    def oversized_source(_error):
        return oversized_request(_error)

    def live_collection_allowed() -> bool:
        return live_device_access_allowed(app)

    @app.route('/api/capabilities', methods=['GET'])
    def capabilities():
        return jsonify({
            'live_device_access': live_device_access_allowed(app),
            'tsf_enabled': True,
            'tsf_max_zip_mb': int(app.config.get('TSF_MAX_ZIP_MB', 500)),
            'max_upload_mb': int(app.config.get('MAX_UPLOAD_MB', 500 if app.config.get('WEB_MODE') == 'local' else 50)),
        })

    @app.route('/api/vendors', methods=['GET'])
    def list_vendors():
        """Return registered source-reporting vendors."""
        active_collectors = collectors()
        registered_collectors = {collector.vendor_id: collector for collector in active_collectors.list()}
        sources = [
            {
                'vendor_id': reporter.vendor_id,
                'display_name': getattr(reporter, 'display_name', reporter.vendor_id),
                'file_extensions': list(reporter.supported_extensions),
                'max_source_bytes': int(app.config.get('MAX_SOURCE_BYTES', MAX_BYTES)),
                'max_snapshot_bytes': MAX_BYTES,
                'web_report': True,
                'live_collection': (
                    live_collection_allowed()
                    and reporter.vendor_id in registered_collectors
                ),
                'collection': ({'method': registered_collectors[reporter.vendor_id].method,
                                'connection_fields': registered_collectors[reporter.vendor_id].fields}
                               if reporter.vendor_id in registered_collectors else None),
            }
            for reporter in source_reporters.list()
        ]
        return jsonify({
            'success': True,
            'sources': sources,
        })

    @app.route('/api/preview', methods=['POST'])
    def preview_migration():
        """Read a source configuration and return a cheap, source-only preview."""
        try:
            source_vendor = request.form.get('source_vendor', 'fortigate')
            if 'file' not in request.files or request.files['file'].filename == '':
                return jsonify({'success': False, 'error': 'A configuration file is required'}), 400

            if source_vendor.strip().lower() == 'auto':
                source_vendor = _detect_source_vendor(request.files['file'])

            metrics = SourceReportMetrics() if _parse_bool(request.form.get('collect_metrics')) else None
            started = perf_counter()
            reporter = source_reporters.get(source_vendor)
            source_vendor = reporter.vendor_id
            entry = analyze_request_source({}, source_vendor, metrics=metrics, use_cache=True)
            analysis = entry.analysis
            preview_options = {'include_source_commands': False} if source_vendor == 'fortigate' else {}
            defer_details = source_vendor in {'fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa'} and _parse_bool(request.form.get('defer_details'))
            if defer_details:
                preview_options['defer_details'] = True
            report = _timed(metrics, 'web_preview_construction', lambda: normalize_web_report(reporter.build_preview(analysis, **preview_options), source_vendor, copy=False))
            if defer_details:
                if source_vendor == 'juniper_srx':
                    report['deferred_sections'] = report.pop('deferred_sections', {})
                else:
                    summary = report['summary']
                    report['deferred_sections'] = {
                        'addresses': summary['objects']['addresses'],
                        'source_inventory': summary['records'],
                    }
            response = {
                'success': True,
                **report,
                'source_evidence': entry.evidence, 'source_digest': entry.source_digest,
            }
            if metrics is not None:
                metrics.total_duration_ms = (perf_counter() - started) * 1000
                metrics.add('preview_total', metrics.total_duration_ms)
                response['diagnostics'] = {'metrics': metrics.as_dict()}
            return jsonify(response)
        except ConfigurationDecodeError:
            return jsonify({'success': False, 'error': 'Configuration file is not valid UTF-8.', 'stage': 'decode'}), 400
        except _VendorAutoDetectError as exc:
            return jsonify({'success': False, 'error': str(exc)}), 400
        except KeyError:
            return jsonify({'success': False, 'error': 'Unsupported source vendor'}), 400
        except SourceSizeError:
            raise
        except SourceCacheExpiredError:
            raise
        except ValueError:
            return jsonify({'success': False, 'error': 'Invalid source configuration'}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({'success': False, 'error': 'Source preview failed'}), 500

    @app.route('/api/preview/section', methods=['POST'])
    def preview_section():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({'error': 'Preview section request must be an object'}), 400
        vendor, section = payload.get('source_vendor'), payload.get('section')
        if vendor == 'juniper_srx':
            if section not in ('addresses', 'address_groups', 'source_inventory', 'policies',
                               'effective_objects', 'inheritance', 'group_inheritance', 'detailed_provenance'):
                return jsonify({'error': 'Unsupported preview section'}), 400
        elif vendor not in ('fortigate', 'palo_alto', 'cisco_asa') or section not in ('addresses', 'source_inventory', 'policies'):
            return jsonify({'error': 'Unsupported preview section'}), 400
        try:
            entry = analyze_request_source(payload, vendor, use_cache=True)
            reporter = source_reporters.get(vendor)
            if vendor == 'juniper_srx':
                return jsonify(reporter.build_preview(entry.analysis, detail_section=section))
            if section == 'policies':
                report = normalize_web_report(
                    reporter.build_preview(
                        entry.analysis, defer_details=True, include_source_commands=False,
                    ),
                    vendor,
                    copy=False,
                )
                return jsonify({'rows': report['sections']['policies']})
            return jsonify(reporter.build_preview(
                entry.analysis, detail_section=section, include_source_commands=False,
            ))
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except (ConfigurationDecodeError, ValueError):
            return jsonify({'error': 'Invalid source configuration'}), 400

    @app.route('/api/source-objects/analysis', methods=['POST'])
    def analyze_source_objects():
        """Run bounded address analysis only when requested by the Objects view."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({'error': 'Object analysis request must be an object'}), 400
        vendor = payload.get('source_vendor')
        analysis_type = payload.get('analysis_type')
        if vendor not in ('fortigate', 'palo_alto'):
            return jsonify({'error': 'Object analysis supports FortiGate and Palo Alto sources'}), 400
        if analysis_type not in ('duplicates', 'overlaps', 'usage', 'migration_readiness'):
            return jsonify({'error': 'Unsupported object analysis'}), 400
        try:
            entry = analyze_request_source(payload, vendor, use_cache=True)
            reporter = source_reporters.get(vendor)
            address_report = reporter.build_preview(entry.analysis, detail_section='addresses')
            addresses = address_report.get('rows', ())
            if analysis_type == 'duplicates':
                from fwmigrate.source_reporting.object_analysis.duplicates import find_potential_duplicates

                result = {'results': find_potential_duplicates(addresses)}
            elif analysis_type == 'overlaps':
                from fwmigrate.source_reporting.object_analysis.overlaps import find_address_overlaps

                result = find_address_overlaps(
                    addresses, offset=payload.get('offset', 0), limit=payload.get('limit', 100),
                )
            elif analysis_type == 'usage':
                from fwmigrate.source_reporting.object_analysis.usage import object_usage

                result = {'results': [object_usage(
                    row['object_id'], (), coverage_complete=False,
                    object_name=row.get('name'), scope_id=row.get('scope_id'),
                ) for row in addresses if row.get('object_id')]}
            else:
                from fwmigrate.source_reporting.object_analysis.migration_readiness import migration_readiness

                result = {'results': [migration_readiness(row['object_id'], None)
                                      for row in addresses if row.get('object_id')]}
            return jsonify({'success': True, 'analysis_type': analysis_type, **result})
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except (ConfigurationDecodeError, ValueError):
            return jsonify({'error': 'Invalid source configuration'}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({'error': 'Object analysis failed'}), 500

    @app.route('/api/lifecycle', methods=['GET'])
    def evaluate_lifecycle():
        """Evaluate live hardware/firmware lifecycle status for FortiGate or PAN-OS."""
        vendor = (request.args.get('vendor') or '').strip().lower()
        if vendor == 'fortigate':
            from fwmigrate.source_reporting.lifecycle import (
                build_fortigate_lifecycle_card,
                evaluate_fortigate_lifecycle,
            )

            model = (request.args.get('model') or '').strip()
            firmware = (request.args.get('firmware') or '').strip()
            result = evaluate_fortigate_lifecycle(model, firmware, cache_only=False)
            return jsonify({'success': True, 'lifecycle': build_fortigate_lifecycle_card(result)})
        if vendor == 'palo_alto':
            from fwmigrate.source_reporting.lifecycle import (
                build_paloalto_lifecycle_card,
                evaluate_paloalto_lifecycle,
            )

            version = (request.args.get('version') or '').strip()
            exact_param = request.args.get('exact')
            is_exact = True if exact_param is None else _parse_bool(exact_param)
            result = evaluate_paloalto_lifecycle(
                version,
                is_exact_version=is_exact,
                cache_only=False,
            )
            return jsonify({'success': True, 'lifecycle': build_paloalto_lifecycle_card(result)})
        return jsonify({'success': False, 'error': 'Unsupported lifecycle vendor'}), 400

    def collection_options():
        if not live_collection_allowed():
            raise PermissionError('Remote live collection is disabled on this server.')
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            raise ValueError('Collection request must be a JSON object.')
        collector = collectors().get(payload.get('vendor'))
        return collector, collector.validate_options(payload.get('connection'))

    @app.route('/api/collection/test', methods=['POST'])
    def test_collection_connection():
        try:
            collector, options = collection_options()
        except PermissionError:
            _LOGGER.warning('Collection test denied by policy.')
            return jsonify({'success': False, 'error': 'Remote live collection is disabled on this server.'}), 403
        except SourceSizeError:
            raise
        except ValueError:
            _LOGGER.info('Invalid collection test request.')
            return jsonify({'success': False, 'error': 'Invalid collection request.'}), 400
        try:
            collector.test_connection(options)
            return jsonify({'success': True, 'status': 'CONNECTED'})
        except HTTPException:
            raise
        except CollectionError:
            if collector.vendor_id == 'cisco_asa':
                return jsonify({'success': False, 'error': 'ASA connection or configuration-read authorization failed.'}), 502
            return jsonify({'success': False, 'error': 'Connection failed. Check the device and credentials.'}), 502
        except Exception:
            return jsonify({'success': False, 'error': 'Connection failed. Check the device and credentials.'}), 502

    @app.route('/api/collection/discover', methods=['POST'])
    def discover_collection_targets():
        try:
            collector, options = collection_options()
        except PermissionError:
            _LOGGER.warning('Collection discovery denied by policy.')
            return jsonify({'success': False, 'error': 'Remote live collection is disabled on this server.'}), 403
        except SourceSizeError:
            raise
        except ValueError:
            _LOGGER.info('Invalid collection discovery request.')
            return jsonify({'success': False, 'error': 'Invalid collection request.'}), 400
        discover_fn = getattr(collector, 'discover', None)
        if not callable(discover_fn):
            return jsonify({'success': False, 'error': 'Target discovery is not supported for this vendor.'}), 400
        try:
            discovery = discover_fn(options)
            return jsonify({'success': True, 'discovery': discovery})
        except HTTPException:
            raise
        except CollectionError:
            return jsonify({'success': False, 'error': 'Discovery failed. Check the device and credentials.'}), 502
        except Exception:
            return jsonify({'success': False, 'error': 'Discovery failed. Check the device and credentials.'}), 502

    @app.route('/api/collection/collect', methods=['POST'])
    def collect_configuration():
        try:
            collector, options = collection_options()
        except PermissionError:
            _LOGGER.warning('Collection request denied by policy')
            return jsonify({'success': False, 'error': 'Remote live collection is disabled on this server.'}), 403
        except SourceSizeError:
            raise
        except ValueError:
            return jsonify({'success': False, 'error': 'Invalid collection request.'}), 400
        try:
            source = collector.collect(options)
            if source.status == CollectionStatus.FAILED or not source.source_text.strip():
                return jsonify({'success': False, 'error': 'Collection returned no usable source.'}), 502
            snapshot = make_snapshot(source)
            digest = compute_source_digest(snapshot['source_text'], source.vendor_id, collection_snapshot=True)
            reporter = source_reporters.get(source.vendor_id)
            preview = None
            try:
                analysis = reporter.analyze_source(snapshot['source_text'])
                cache_source_analysis(source.vendor_id, digest, analysis, snapshot['source_text'])
                preview = normalize_web_report(reporter.build_preview(analysis), source.vendor_id, copy=False)
                preview['source_digest'] = digest
            except ValueError:
                if source.vendor_id != 'cisco_ftd' or (source.metadata or {}).get('management_mode') != 'fdm':
                    raise
            return jsonify({
                'success': True,
                'collection': {'vendor': source.vendor_id, 'method': source.method, 'status': snapshot['status'],
                               'parts': snapshot['parts'], 'warnings': snapshot['warnings'],
                               'metadata': source.metadata},
                'preview': preview,
                'snapshot': snapshot, 'source_digest': digest,
            })
        except HTTPException:
            raise
        except CollectionError:
            if collector.vendor_id == 'cisco_asa':
                return jsonify({'success': False, 'error': 'ASA rejected or could not verify a configuration read.'}), 502
            return jsonify({'success': False, 'error': 'Collection or extraction failed. Check the device configuration and connection.'}), 502
        except Exception:
            return jsonify({'success': False, 'error': 'Collection or extraction failed. Check the device configuration and connection.'}), 502

    @app.route('/api/collection/snapshot/import', methods=['POST'])
    def import_collection_snapshot():
        try:
            uploaded = request.files.get('file')
            raw = uploaded.read(MAX_BYTES + 1) if uploaded else request.stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise SourceSizeError("Snapshot exceeds the size limit")
            source = parse_snapshot(raw)
            digest = compute_source_digest(source.source_text, source.vendor_id, collection_snapshot=True)
            reporter = source_reporters.get(source.vendor_id)
            snapshot = make_snapshot(source)
            analysis = reporter.analyze_source(snapshot['source_text'])
            cache_source_analysis(source.vendor_id, digest, analysis, snapshot['source_text'])
            preview = normalize_web_report(reporter.build_preview(analysis), source.vendor_id, copy=False)
            preview['source_digest'] = digest
            return jsonify({'success': True, 'vendor_id': source.vendor_id, 'snapshot': snapshot, 'source_digest': digest,
                            'collection': {'status': source.status.value, 'parts': [asdict(part) for part in source.parts],
                                           'warnings': source.warnings}, 'preview': preview})
        except SourceSizeError:
            raise
        except ValueError:
            return jsonify({'success': False, 'error': 'Invalid or unsupported collection snapshot.'}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({'success': False, 'error': 'Snapshot import failed.'}), 400

    @app.route('/api/extract/excel', methods=['POST'])
    @limit_export_response
    def extract_excel():
        """Parse a source configuration and download its vendor-native report."""
        try:
            payload = request.get_json(silent=True, cache=False) if request.is_json else request.form.to_dict()
            if not isinstance(payload, dict):
                return jsonify({'error': 'Source request must be an object'}), 400
            source_vendor = request.form.get('source_vendor') or payload.get('source_vendor') or 'fortigate'
            metrics = (
                SourceReportMetrics()
                if _parse_bool(request.form.get('collect_metrics') or payload.get('collect_metrics'))
                or _LOGGER.isEnabledFor(logging.DEBUG)
                else None
            )
            total_started = perf_counter()
            default_profile = ExcelExportProfile.FAST
            profile_value = request.form.get('excel_profile') or payload.get('excel_profile') or default_profile.value
            try:
                profile = ExcelExportProfile(profile_value)
            except (TypeError, ValueError):
                return jsonify({'error': 'excel_profile must be one of: fast, full'}), 400
            if not isinstance(source_vendor, str):
                return jsonify({'error': 'source_vendor must be a string'}), 400
            reporter = source_reporters.get(source_vendor)
            source_vendor = reporter.vendor_id
            entry = analyze_request_source(payload, source_vendor, metrics=metrics, use_cache=True)
            analysis = entry.analysis
            workbook = io.BytesIO()
            export_started = perf_counter()
            source_name = entry.source_name
            export_metrics = (
                ExcelExportMetrics()
                if metrics is not None and profile is ExcelExportProfile.FAST and source_vendor == 'fortigate'
                else None
            )
            export_options = {'profile': profile, 'source_name': source_name}
            if entry.collection_status is not None:
                export_options['collection_status'] = entry.collection_status.value
                if isinstance(entry.evidence, dict):
                    export_options['collection_parts'] = entry.evidence.get('parts', ())
                    export_options['collection_warnings'] = entry.evidence.get('warnings', ())
            if export_metrics is not None:
                export_options['metrics'] = export_metrics
            try:
                reporter.export_excel(analysis, workbook, **export_options)
            except BaseException:
                workbook.close()
                raise
            export_elapsed = perf_counter() - export_started
            if metrics is not None:
                metrics.add('excel export call', export_elapsed * 1000)
                if export_metrics is not None:
                    metrics.details['excel_export'] = export_metrics.as_dict()
            workbook.seek(0)
            response = send_file(
                workbook,
                mimetype=XLSX_MIMETYPE,
                as_attachment=True,
                download_name=f'firewall_inventory_{_safe_vendor_filename(source_vendor)}.xlsx',
            )
            if metrics is not None:
                metrics.add('response preparation', (perf_counter() - export_started - export_elapsed) * 1000)
                metrics.total_duration_ms = (perf_counter() - total_started) * 1000
                _LOGGER.debug(
                    "Excel endpoint metrics: cache_hit=%s profile=%s %s",
                    False,
                    profile.value,
                    metrics.as_dict(),
                )
            return response
        except ExcelReportLimitError:
            return jsonify({'error': 'Report exceeds Excel worksheet limits. Reduce the source scope and retry.'}), 422
        except ExcelExportUnavailableError:
            return jsonify({'error': 'Excel export is unavailable for this source.'}), 503
        except ConfigurationDecodeError:
            return jsonify({'error': 'Configuration file is not valid UTF-8.', 'stage': 'decode'}), 400
        except KeyError:
            return jsonify({'error': 'Vendor-native Excel is not available'}), 422
        except SourceSizeError:
            raise
        except SourceCacheExpiredError:
            raise
        except ValueError:
            return jsonify({'success': False, 'error': 'Invalid source configuration'}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({'error': 'Source Excel export failed'}), 500

    def _run_where_used(forced_vendor: str | None = None):
        try:
            payload = request.get_json(silent=True, cache=False)
            if not isinstance(payload, dict):
                return jsonify({'success': False, 'error': 'Where-used request must be a JSON object'}), 400
            vendor = (forced_vendor or payload.get('source_vendor') or '').strip().lower()
            if vendor not in {'fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa'}:
                return jsonify({'success': False, 'error': 'Where-used search supports fortigate, palo_alto, juniper_srx, and cisco_asa only'}), 400
            query = payload.get('query')
            if not isinstance(query, str) or not query.strip():
                return jsonify({'success': False, 'error': 'Search query is required'}), 400
            entry = analyze_request_source(payload, vendor, use_cache=True)
            if vendor == 'fortigate':
                from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used

                result = search_fortigate_where_used(entry.analysis.extracted.config, query)
            elif vendor == 'palo_alto':
                from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used

                result = search_paloalto_where_used(entry.analysis.config, query)
            elif vendor == 'cisco_asa':
                from fwmigrate.vendors.cisco_asa.where_used import search_cisco_asa_where_used

                result = search_cisco_asa_where_used(entry.analysis.config, query)
            else:
                from fwmigrate.vendors.juniper_srx.where_used import search_juniper_where_used

                result = search_juniper_where_used(entry.analysis, query)
            return jsonify({'success': True, **result})
        except SourceCacheExpiredError:
            raise
        except ConfigurationDecodeError:
            return jsonify({'success': False, 'error': 'Configuration file is not valid UTF-8.'}), 400
        except SourceSizeError:
            raise
        except ValueError as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid where-used request')}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({'success': False, 'error': 'Where-used search failed'}), 500

    @app.route('/api/source/where-used', methods=['POST'])
    def source_where_used():
        """Search source objects and references across supported vendor source state."""
        return _run_where_used()

    @app.route('/api/fg/where-used', methods=['POST'])
    def fg_where_used():
        """Search IPv4/CIDR/object references across FortiGate source state."""
        return _run_where_used('fortigate')

    @app.route('/api/pa/where-used', methods=['POST'])
    def pa_where_used():
        """Search IPv4/CIDR/object references across PAN-OS source state."""
        return _run_where_used('palo_alto')

