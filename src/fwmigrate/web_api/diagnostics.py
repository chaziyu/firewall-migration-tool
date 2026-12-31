"""HTTP endpoints for Phase 2 security audit, local-only exposure probe, PM Lookup, and SSL-to-IPSec."""

from __future__ import annotations

import logging
from threading import Lock

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.diagnostics_contracts import SUPPORTED_DIAGNOSTIC_VENDORS, SUPPORTED_STATIC_AUDIT_VENDORS
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError
from fwmigrate.web_support.request_controls import exposure_probe_access_allowed, limit_export_response
from fwmigrate.web_support.request_source import SourceCacheExpiredError, analyze_request_source

_LOGGER = logging.getLogger(__name__)


def _parse_audit_request(*, static=False):
    payload = request.get_json(silent=True, cache=False)
    if not isinstance(payload, dict):
        raise ValueError("Diagnostic request must be a JSON object")
    vendor = str(payload.get("source_vendor") or "").strip().lower()
    supported = SUPPORTED_STATIC_AUDIT_VENDORS if static else SUPPORTED_DIAGNOSTIC_VENDORS
    if vendor not in supported:
        raise ValueError("Security diagnostics support fortigate, palo_alto, cisco_asa, and juniper_srx only" if not static else "Static security assessment is unsupported for this vendor")
    entry = analyze_request_source(payload, vendor, use_cache=True)
    return vendor, entry


def register_diagnostic_routes(app) -> None:
    service = None
    service_lock = Lock()

    def get_service():
        nonlocal service
        if service is None:
            with service_lock:
                if service is None:
                    from fwmigrate.application.diagnostics import DiagnosticsService

                    service = DiagnosticsService(analysis_cache=app.extensions.get("analysis_cache"))
        return service

    @app.route("/api/source/overview", methods=["POST"])
    def source_overview():
        """Analyze public exposure and system posture without the full audit."""
        try:
            _vendor, entry = _parse_audit_request(static=True)
            return jsonify(get_service().run_overview(entry))
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid overview request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Overview assessment failed")
            return jsonify({"success": False, "error": "Overview assessment failed"}), 500

    @app.route("/api/source/audit", methods=["POST"])
    def source_security_audit():
        """Run static security audit (certs, exposure, posture, hygiene, quick audit)."""
        try:
            _vendor, entry = _parse_audit_request(static=True)
            return jsonify(get_service().run_security_audit(entry))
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
        if not exposure_probe_access_allowed(app):
            return jsonify({"success": False, "error": "Live exposure probing is disabled on this server."}), 403
        try:
            _vendor, entry = _parse_audit_request()
            connect_fn = app.config.get("EXPOSURE_PROBE_CONNECT_FN")
            return jsonify(get_service().run_exposure_probe(entry, connect_fn=connect_fn))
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
        """Run backup-config Preventive Maintenance (PM) Lookup."""
        try:
            _vendor, entry = _parse_audit_request()
            return jsonify({"success": True, **get_service().evaluate_pm_lookup(entry)})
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
            _vendor, entry = _parse_audit_request()
            artifact = get_service().export_pm_lookup_excel(entry)
            return artifact_response(artifact)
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
            return jsonify(get_service().run_ssl_to_ipsec(entry, vdom=vdom, overrides=payload.get("overrides")))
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
