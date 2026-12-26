# Pair-specific migration architecture

This package contains directional migration planning. It is separate from source extraction and reporting and must not introduce a vendor-neutral firewall IR.

Implemented directional pairs:

```text
Cisco ASA → FortiGate (reviewed offline export, FortiOS 7.4.6 Central NAT)
Cisco ASA → Palo Alto PAN-OS (reviewed offline `.set` export, PAN-OS 11.1)
Check Point R81 → Palo Alto PAN-OS (reviewed offline `.set` export, PAN-OS 11.1)
Check Point R81 → FortiGate (reviewed offline `.conf` export, FortiOS 7.4.6 Central NAT)
FortiGate → Palo Alto PAN-OS (reviewed offline export)
Palo Alto PAN-OS → FortiGate (reviewed CLI export only)
```

These six directional implementations produce **offline reviewed exports** (`deployment_available=False` across all pairs). Only FortiGate and PAN-OS are conversion destinations. The other vendor readers remain independent of conversion.

Use the [migration pipeline overview](../../../docs/architecture/migration.md) and [`docs/references/vendor/`](../../../docs/references/vendor/)
for current versions, feature subsets, destination-comparison limits and manual
activation requirements. `builtin.py` registers implemented planners and public
workflow metadata; `/api/migration/pairs` exposes that metadata. This architecture
guide is not an independent capability policy.

Current flow:

```text
Source VendorConfig / DerivedViews
→ Pair-specific Requirements
→ Target Evidence / Engineer Decisions
→ Deterministic Design Session
→ Pair-specific MigrationPlan
→ Target Validation / Object Reuse
→ Dependency-aware CREATE / CONFIGURE / REUSE / BLOCK disposition
→ Validation
→ RenderedMigration
```

A pair-specific migration plan is not a target `VendorConfig` or a complete target configuration. It contains pair-owned planned items, source provenance, review status, and findings required to produce a reviewed migration artifact. Source reporting remains independent of conversion, and pair implementations do not import other pair implementations.

Package responsibilities:

```text
planning/          deterministic source-to-plan mappings
design/            deterministic reviewed design session
review/            engineer-facing review context and evidence
target/            target evidence, reuse, validation, and disposition
recommendations/   pair-specific guidance only
rendering/         pair-specific target CLI or API request rendering
application/       workflow-facing application services
```

Import implementation modules from these grouped packages directly. Do not add top-level compatibility shim modules that duplicate `planning/`, `rendering/`, `review/`, `target/`, or `recommendations/`.

Do not add generic source/target models, shared cross-vendor mapping tables, a `TargetVendorConfig` abstraction, or a vendor-neutral migration IR. Unimplemented migration pairs must fail closed.

The reverse pair has its own `FGMigrationPlan`, options, target evidence,
deterministic approval, application facade, and FortiOS renderer under
`palo_alto_to_fortigate/`. It consumes the existing native PAN-OS analysis directly.
It does not call the forward converter or construct a target source-model object.
It has no live FortiGate deployment path.
See [`docs/architecture/migration.md`](../../../docs/architecture/migration.md) and `palo_alto_to_fortigate/`.

The Check Point source pairs generate reviewed native FortiOS and PAN-OS candidates. Source completeness and policy/NAT proof remain mandatory.

The Check Point pairs share source scoping and offline preparation and generation
in `checkpoint_source_scope.py` and `checkpoint_offline.py`. Each pair retains
its own target planning, options and renderer. Object scopes skip traffic
planning. Full plans fail closed on blocking findings. The former destination
comparison and approval APIs are retired. See the migration architecture guide
for artifact verification and CLI behavior.
