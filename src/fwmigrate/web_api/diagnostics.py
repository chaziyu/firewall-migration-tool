"""HTTP endpoints for Phase 2 security audit, local-only exposure probe, PM Lookup, and SSL-to-IPSec."""

from __future__ import annotations

import io
import logging

from flask import jsonify, request, send_file
from werkzeug.exceptions import HTTPException

from fwmigrate.application.diagnostics import DiagnosticsApplicationService
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _safe_vendor_filename
from fwmigrate.web_support.request_controls import limit_export_response, live_device_access_allowed
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    analyze_request_source,
    get_source_application_service,
)

_LOGGER = logging.getLogger(__name__)
_SUPPORTED_VENDORS = frozenset({"fortigate", "palo_alto"})


def _parse_audit_request():
    payload = request.get_json(silent=True, cache=False)
    if not isinstance(payload, dict):
        raise ValueError("Diagnostic request must be a JSON object")
    vendor = str(payload.get("source_vendor") or "").strip().lower()
    if vendor not in _SUPPORTED_VENDORS:
        raise ValueError("Security diagnostics support fortigate and palo_alto only")
    entry = analyze_request_source(payload, vendor, use_cache=True)
    return vendor, entry


def register_diagnostic_routes(app) -> None:
    @app.route("/api/source/audit", methods=["POST"])
    def source_security_audit():
        """Run static security audit (certs, exposure, posture, hygiene, quick audit)."""
        try:
            vendor, entry = _parse_audit_request()
            audit = DiagnosticsApplicationService(get_source_application_service()).security_audit_entry(vendor, entry)
            return jsonify({"success": True, **audit})
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid security audit request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Security audit failed")
            return jsonify({"success": False, "error": "Security audit failed"}), 500

    @app.route("/api/source/exposure-probe", methods=["POST"])
    def source_exposure_probe():
        """Perform local-only TCP/TLS/SSH reachability checks on exposed public management targets."""
        if not live_device_access_allowed(app):
            return jsonify({"success": False, "error": "Live exposure probing is disabled on this server."}), 403
        try:
            from fwmigrate.source_reporting.exposure import probe_exposure_targets

            vendor, entry = _parse_audit_request()
            if vendor == "fortigate":
                from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure

                findings = find_fortigate_exposure(entry.analysis.extracted.config)
            else:
                from fwmigrate.vendors.palo_alto.security_audit import find_paloalto_exposure

                findings = find_paloalto_exposure(entry.analysis.config, entry.analysis.derived)
            connect_fn = app.config.get("EXPOSURE_PROBE_CONNECT_FN")
            probe_result = probe_exposure_targets(findings, connect_fn=connect_fn)
            return jsonify({"success": True, "vendor": vendor, **probe_result})
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid exposure probe request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Exposure reachability probe failed")
            return jsonify({"success": False, "error": "Exposure reachability probe failed"}), 500

    @app.route("/api/source/pm-lookup", methods=["POST"])
    def source_pm_lookup():
        """Run backup-config Preventive Maintenance (PM) Lookup for FortiGate or Palo Alto."""
        try:
            vendor, entry = _parse_audit_request()
            result = DiagnosticsApplicationService(get_source_application_service()).pm_lookup_entry(vendor, entry)
            return jsonify({"success": True, **result})
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid PM Lookup request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("PM Lookup failed")
            return jsonify({"success": False, "error": "PM Lookup failed"}), 500

    @app.route("/api/source/pm-lookup/export", methods=["POST"])
    @limit_export_response
    def source_pm_lookup_export():
        """Export PM Lookup checklist evaluation to a formatted single-sheet Excel workbook."""
        try:
            vendor, entry = _parse_audit_request()
            xlsx_bytes = DiagnosticsApplicationService(get_source_application_service()).export_pm_lookup_entry(vendor, entry)
            return send_file(
                io.BytesIO(xlsx_bytes),
                mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                as_attachment=True,
                download_name=f"{_safe_vendor_filename(vendor)}_pm_lookup.xlsx",
            )
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid PM Lookup export request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("PM Lookup Excel export failed")
            return jsonify({"success": False, "error": "PM Lookup Excel export failed"}), 500

    @app.route("/api/source/ssl-to-ipsec", methods=["POST"])
    def source_ssl_to_ipsec():
        """Run FortiGate SSL-VPN -> Dial-up IPSec (IKEv2) readiness audit & CLI draft."""
        try:
            payload = request.get_json(silent=True, cache=False)
            if not isinstance(payload, dict):
                raise ValueError("SSL-to-IPSec request must be a JSON object")
            vendor = str(payload.get("source_vendor") or "").strip().lower()
            if vendor != "fortigate":
                raise ValueError("SSL-VPN to IPSec assistant supports fortigate only")
            vdom = str(payload.get("vdom") or "").strip() or None
            entry = analyze_request_source(payload, "fortigate", use_cache=True)
            result = DiagnosticsApplicationService(get_source_application_service()).ssl_to_ipsec_entry(entry, vdom=vdom)
            return jsonify({"success": True, **result})
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid SSL-to-IPSec request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("SSL-to-IPSec analysis failed")
            return jsonify({"success": False, "error": "SSL-to-IPSec analysis failed"}), 500
