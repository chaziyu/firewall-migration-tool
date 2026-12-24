"""HTTP endpoints for Phase 3 Traffic Simulators & Structural Config Diff."""

from __future__ import annotations

import logging

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.errors import SourceLimitError
from fwmigrate.application.simulator_contracts import (
    SUPPORTED_DIFF_VENDORS,
    SUPPORTED_POLICY_VENDORS,
    SUPPORTED_ROUTE_VENDORS,
)
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    _read_uploaded_bytes,
    analyze_request_source,
    build_app_dependencies,
)

_LOGGER = logging.getLogger(__name__)


def _parse_simulator_json(*, supported_vendors: frozenset[str] = SUPPORTED_POLICY_VENDORS):
    payload = request.get_json(silent=True, cache=False)
    if not isinstance(payload, dict):
        raise ValueError("Simulator request must be a JSON object")
    vendor = str(payload.get("source_vendor") or "").strip().lower()
    if vendor not in supported_vendors:
        raise ValueError(f"This diagnostic supports {', '.join(sorted(supported_vendors))} only")
    entry = analyze_request_source(payload, vendor, use_cache=True)
    return vendor, entry, payload


def register_simulator_routes(app) -> None:
    """Register Phase 3 simulator and config-diff endpoints."""

    def _service():
        from fwmigrate.application.simulators import SimulatorsService

        return SimulatorsService(build_app_dependencies(use_cache=True))

    @app.route("/api/source/policy-lookup", methods=["POST"])
    def source_policy_lookup():
        try:
            _vendor, entry, payload = _parse_simulator_json()
            return jsonify(_service().policy_lookup(entry, payload))
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid policy lookup request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Policy lookup failed")
            return jsonify({"success": False, "error": "Policy lookup failed"}), 500

    @app.route("/api/source/route-lookup", methods=["POST"])
    def source_route_lookup():
        try:
            _vendor, entry, payload = _parse_simulator_json(supported_vendors=SUPPORTED_ROUTE_VENDORS)
            return jsonify(_service().route_lookup(entry, payload))
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid route lookup request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Route lookup failed")
            return jsonify({"success": False, "error": "Route lookup failed"}), 500

    @app.route("/api/source/packet-trace", methods=["POST"])
    def source_packet_trace():
        try:
            _vendor, entry, payload = _parse_simulator_json()
            return jsonify(_service().packet_trace(entry, payload))
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid packet trace request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Packet trace failed")
            return jsonify({"success": False, "error": "Packet trace failed"}), 500

    @app.route("/api/source/config-diff", methods=["POST"])
    def source_config_diff():
        try:
            if request.files or request.form:
                payload = {
                    "source_vendor": request.form.get("source_vendor", ""),
                    "source": request.form.get("source") or None,
                    "source_digest": request.form.get("source_digest") or None,
                    "source_name": request.form.get("source_name") or None,
                }
            else:
                payload = request.get_json(silent=True, cache=False)
                if not isinstance(payload, dict):
                    raise ValueError("Config diff request must be multipart form data or JSON")

            vendor = str(payload.get("source_vendor") or "").strip().lower()
            if vendor not in SUPPORTED_DIFF_VENDORS:
                raise ValueError("Config diff supports fortigate, palo_alto, cisco_asa, and juniper_srx only")

            before_entry = analyze_request_source(payload, vendor, use_cache=True)
            uploaded = request.files.get("compare_file")
            svc = _service()
            if uploaded and uploaded.filename:
                after_analysis, after_name = svc.analyze_comparison_source(
                    vendor,
                    raw_bytes=_read_uploaded_bytes(uploaded),
                    filename=uploaded.filename,
                )
            else:
                json_payload = request.get_json(silent=True, cache=False)
                compare_src = json_payload.get("compare_source") if isinstance(json_payload, dict) else None
                after_analysis, after_name = svc.analyze_comparison_source(
                    vendor,
                    compare_source=compare_src,
                )
            return jsonify(svc.config_diff(before_entry, after_analysis, after_name=after_name))
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except SourceLimitError as exc:
            raise SourceSizeError(str(exc)) from exc
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid config diff request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Config diff failed")
            return jsonify({"success": False, "error": "Config diff failed"}), 500
