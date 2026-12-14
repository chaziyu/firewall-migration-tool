"""Management-mode dispatcher for Cisco FTD live collection (FMC and FDM)."""

from .fdm import CiscoFDMCollector
from .fmc import CiscoFMCCollector


class CiscoFTDCollector:
    """Dispatcher for Cisco FTD live collection (defaults to FMC, supports FDM)."""

    vendor_id = "cisco_ftd"
    method = "https"
    fields = CiscoFMCCollector.fields
    _domain_objects = CiscoFMCCollector._domain_objects
    _domain_policies = CiscoFMCCollector._domain_policies
    _domain_administration = CiscoFMCCollector._domain_administration
    _policy_children = CiscoFMCCollector._policy_children
    _detail_fields = CiscoFMCCollector._detail_fields
    _endpoint_contracts = CiscoFMCCollector._endpoint_contracts

    def __init__(self, session_factory=None, management_mode="fmc"):
        mode = (management_mode or "fmc").strip().lower()
        if mode not in {"fmc", "fdm"}:
            raise ValueError(f"Unsupported Cisco FTD management mode: {management_mode}")
        self.management_mode = mode
        self._session_factory = session_factory
        self._fmc = CiscoFMCCollector(session_factory=session_factory)
        self._fdm = CiscoFDMCollector(session_factory=session_factory)
        self._delegate = self._fdm if mode == "fdm" else self._fmc

    def _resolve_mode(self, payload):
        raw = payload.get("management_mode") if isinstance(payload, dict) else None
        mode = (str(raw).strip().lower() if raw is not None and str(raw).strip() else self.management_mode)
        if mode not in {"fmc", "fdm"}:
            raise ValueError(f"Unsupported Cisco FTD management mode: {mode}")
        return mode

    def validate_options(self, connection):
        mode = self._resolve_mode(connection)
        target = self._fdm if mode == "fdm" else self._fmc
        return target.validate_options(connection)

    def test_connection(self, options):
        mode = self._resolve_mode(options)
        target = self._fdm if mode == "fdm" else self._fmc
        return target.test_connection(options)

    def discover(self, options):
        mode = self._resolve_mode(options)
        target = self._fdm if mode == "fdm" else self._fmc
        return target.discover(options)

    def collect(self, options):
        mode = self._resolve_mode(options)
        target = self._fdm if mode == "fdm" else self._fmc
        return target.collect(options)

    def _session(self, options):
        return self._fmc._session(options)

    @staticmethod
    def _authenticate(session, base, options, refresh=False):
        return CiscoFMCCollector._authenticate(session, base, options, refresh=refresh)

    def _get(self, session, base, url):
        return self._fmc._get(session, base, url)

    def _pages(self, session, base, path, *, cache=None):
        return self._fmc._pages(session, base, path, cache=cache)

    @classmethod
    def _detail_fields_for(cls, path):
        return CiscoFMCCollector._detail_fields_for(path)

    @classmethod
    def _needs_detail(cls, path, item):
        return CiscoFMCCollector._needs_detail(path, item)

    @classmethod
    def _detail_is_complete(cls, path, item):
        return CiscoFMCCollector._detail_is_complete(path, item)

    def _collect_family(self, session, base, path, target, name, parts, part_name=None):
        return self._fmc._collect_family(session, base, path, target, name, parts, part_name=part_name)
