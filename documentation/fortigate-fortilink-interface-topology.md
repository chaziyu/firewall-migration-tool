# FortiGate FortiLink and Interface Topology

## Scope

Implementation branch `codex/fortigate-fortilink-topology`, based on `origin/main` at `f1f3d38142ad7c97b5309e3c4ae7c8d94dc49bd7`.

The source configuration model remains the explicit configuration authority. Topology and references are derived. No appliance access or device changes were performed.

## Semantics and evidence

- FortiLink is represented as an explicit interface role using `set fortilink enable|disable`; its role is independent of interface name and interface type. Missing values are presented as unknown.
- Typed interface fields include `fortilink`, `fortilink-split-interface`, `fortilink-neighbor-detect`, integer `fortilink-backup-link`, `auto-auth-extension-device`, `lacp-mode`, `lacp-speed`, and integer `min-links`.
- Aggregate membership, software-switch membership, hardware-switch port membership, and VLAN parentage are separate edges. The original `parent` field continues to represent `set interface`. `hierarchy_parent` and `relationship_type` identify the selected tree edge; conflicting and unresolved edges stay reviewable.
- Direct configured members are distinct from transitive `physical_interfaces`. Only explicitly defined physical interfaces are reported as physical leaves. Missing or ambiguous members are not synthesized.
- FortiOS 7.2/7.4/7.6 split validation runs only when the source explicitly enables FortiLink, aggregate type, and `fortilink-split-interface`. A configured split aggregate must name exactly two distinct members, each resolving as an explicit physical interface. Unset split settings remain unknown; no default or operational state is inferred. The finding is a configuration review result.
- `min-links` is compared with that aggregate's explicit member count. It is not used to infer runtime status.
- Managed FortiSwitch ports have their own switch ID and port identity. Typed VLAN, trunk, FortiLink-port, MCLAG-ICL, P2P, and stacking fields remain configuration evidence. A port flag, LLDP profile, or trunk label does not create a cable, peer, or operational link edge.
- Native, allowed and untagged VLAN names resolve to an explicit VLAN interface in the managed switch's VDOM. The interface must have an explicit parent interface identified as FortiLink by its FortiLink role or a scoped FortiLink-settings binding. Name-only and VLAN-ID-only matches are rejected; target interface identity, configured VLAN ID and FortiLink parent are retained on each resolved edge.
- Switch-side trunks are distinct from FortiGate aggregate interfaces. Explicit nested trunk members and reverse port-to-trunk references resolve within the same VDOM and managed-switch ID. Missing, ambiguous, duplicate or multiply-owned membership is surfaced without creating a port.
- Configured MCLAG peers are paired only when same-named trunk objects explicitly enable MCLAG on distinct managed switches in one VDOM. Duplicate local trunk identities are ambiguous. ISL peer metadata is preserved as source-reported evidence; an ICL indication without peer identity yields an unresolved edge. Operational status remains unknown.
- FortiLink controller settings retain explicit interface binding and NAC-port fields. Binding resolution is VDOM scoped; unresolved or unscoped references remain explicit.
- Scaling was measured at 0, 1, 10, 25, 50, 100, and 250 synthetic managed switches against the feature base. Full stage timings, output sizes and peak RSS are recorded in [the benchmark result](fortigate-topology-benchmark-results.json); the 250-switch case has higher report/export time and memory use than baseline, so no general performance gain is claimed.
- Outbound FortiGate to PAN-OS planning treats FortiLink-enabled interface semantics as manual review. Ordinary aggregate planning still reads typed LACP mode and follows the existing approval/dependency pipeline.

## Output behavior

- Web interface topology includes VDOM, stable row identity, separate source parent and hierarchy parent, relationship type, aggregate, members, underlying physical interfaces, topology path, explicit FortiLink role, and findings.
- Interface names remain raw in `name` and Excel `Name`; tree labels are separate `display_name` / `Display Name` fields.
- CSV exports retain filtered-row behavior. For topology exports, identity and relationship columns are included even when hidden in the column selector.
- Fast and Full Excel share the same interface relationship columns and Managed Switch Relationships sheet. Managed switch port and FortiLink settings rows retain source fields beside resolved targets and findings.
- Managed switch relationship findings flow into Web/Excel review and the existing migration issue pipeline. The CSV relationship subsection exposes the same source/relationship/target/resolution/evidence fields as Excel.
- Machine-readable ports and paths preserve list order from explicit source configuration. The Web tree sorts sibling display rows for readability.

## Official references consulted

- FortiSwitch 7.2.9, [Configuring FortiLink](https://docs.fortinet.com/document/fortiswitch/7.2.9/fortilink-guide/173260/configuring-fortilink): single physical or multiport aggregate/hardware/software switch, custom FortiLink enablement, FortiLink-enabled software switch and aggregate members, LLDP neighbor detection, and explicit 7.2 support for LAG members of a software switch.
- FortiSwitch 7.2.0, [Configuring FortiLink](https://docs.fortinet.com/document/fortiswitch/7.2.0/fortilink-guide/173260/configuring-fortilink): classic split interface purpose and two distinct physical aggregate members. The 7.2.6 guide has the same split-count statement; this is applied only to explicit split configuration in the matching 7.2 minor version.
- FortiOS 7.2.9, [Interface settings](https://docs.fortinet.com/document/fortigate/7.2.9/administration-guide/574723/interface-settings): interface kinds and switch/VLAN/aggregate GUI semantics.
- FortiOS 7.2.0, [config system interface CLI reference](https://docs.fortinet.com/document/fortigate/7.2.0/cli-reference/8620): LACP speed option, integer min-links, FortiLink options and field types. Fortinet's 7.2.9 deep CLI page was not accessible through the reference browser; the supplied backup header identifies 7.2.9, and any defaults not confirmed for that release/model are left unknown.
- FortiOS 7.4.2, [config system switch-interface CLI reference](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/7620/config-system-switch-interface) and FortiOS 7.2.11, [software switch interfaces](https://docs.fortinet.com/document/fortigate/7.2.11/hardware-acceleration/770848/software-switch-interfaces-and-np-processors): `set member` software-switch structure. (The exact 7.2.2 CLI URL was not discoverable; the official 7.2.11 guide confirms the same interface and membership syntax.)
- FortiOS 7.2.0, [managed-switch CLI reference](https://docs.fortinet.com/document/fortigate/7.2.0/cli-reference/236620/config-switch-controller-managed-switch): nested port fields and integer MCLAG-ICL, P2P, stacking and FortiLink port flags.
- FortiOS 7.2.0, [FortiLink settings CLI reference](https://docs.fortinet.com/document/fortigate/7.2.0/cli-reference/211620/config-switch-controller-fortilink-settings): controller binding and NAC-port settings.
- FortiOS 7.4.3, [managed-switch CLI reference](https://docs.fortinet.com/document/fortigate/7.4.3/cli-reference/308952696/config-switch-controller-managed-switch): managed switch port trunk type/members, native/allowed/untagged VLAN fields, MCLAG and reported peer metadata. This cross-check supplements the source-version 7.2 reference; it does not imply that later defaults apply to 7.2.
- FortiSwitch 7.4.3, [switch configuration CLI reference](https://docs.fortinet.com/document/fortiswitch/7.4.3/fortiswitchos-cli-reference/511852/config-switch): switch-side trunk, FortiLink, ICL and MCLAG configuration semantics.
- FortiSwitch 7.4.5, [transitioning from FortiLink split interface to MCLAG](https://docs.fortinet.com/document/fortiswitch/7.4.5/fortilink-guide/801208/transitioning-from-a-fortilink-split-interface-to-a-fortilink-mclag): explicit MCLAG topology and peer setup cross-check.
- FortiOS 7.4.4, [config system interface CLI reference](https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/317104469/config-system-interface): later-release cross-check that FortiLink backup link is integer and split/neighbor options. This later default is not transferred to the 7.2.9 source.

## Validation results

- Source backup `AABC-DC-FWU48-INT-S_7-2_1688_202611101046.conf` was sanitized in memory for analysis; it was not copied into this repository. It has 65 typed interfaces, 1 configured aggregate member list, 2 aggregate-typed interfaces, and 1 explicit FortiLink flag. No hardware-switch, software-switch, managed-switch, or FortiLink-settings sections were present. One split-setting-unknown review finding was emitted. These counts do not describe physical connectivity.
- Source inventory comparison on the supplied backup: baseline and implementation both report 8,718 source records across 197 paths, 8,198 typed records, 6,752 typed with additional settings, 467 source-only records, 53 empty sections, and 0 model gaps. Field typing changed: the baseline retained one FortiLink value in `raw_extra`; implementation extracts one typed FortiLink value and preserves its explicit value.
- Focused implementation tests cover FortiLink/LACP extraction, aggregate and VLAN ancestry, software and hardware switch membership, VDOM scope, switch-controller ports, FortiLink/NAC settings, split-count and missing-member findings, both Excel profiles, Web rows, and migration review.
- Performance baseline and after numbers are recorded in `fortigate-fortilink-topology-progress.md`. The workload is synthetic and the supplied configuration is not benchmarked in Excel performance runs.
- The additional 0–250 switch workload and its measured report/export cost are recorded in `fortigate-fortilink-topology-progress.md` and `fortigate-topology-benchmark-results.json`.

## Unverified behavior

No live FortiGate/FortiSwitch was accessed. No runtime link, cable, peer, authorization, LLDP or MCLAG state was verified. Model-specific port availability and defaults remain unknown where the backup/documentation does not establish them. FortiLink to VXLAN/remote L3 topologies are preserved as source evidence and are not converted into inferred physical topology.
