from dataclasses import asdict

_DECISION_FORMAT_VERSION = 4


def build_decision_document(source_digest, decision_set):
    return {
        "format_version": _DECISION_FORMAT_VERSION,
        "source_vendor": "fortigate",
        "target_vendor": "palo_alto",
        "source_digest": source_digest,
        "decisions": [item.to_dict() for item in decision_set.decisions],
    }


def options_mapping(options):
    mapping = {
        "vdoms": {name: {key: value for key, value in asdict(item).items() if value is not None}
                   for name, item in options.vdoms.items()},
        "interfaces": {vdom: {name: {key: value for key, value in asdict(item).items() if value is not None}
                              for name, item in mappings.items()}
                       for vdom, mappings in options.interfaces.items()},
    }
    if options.zones is not None:
        mapping["zones"] = {vdom: {name: {"target_zone": item.target_zone} for name, item in mappings.items()
                                    if item.target_zone is not None}
                            for vdom, mappings in options.zones.items()}
    if options.service_names:
        mapping['service_names'] = {vdom: dict(names) for vdom, names in options.service_names.items()}
    return mapping
