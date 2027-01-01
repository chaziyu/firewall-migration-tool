# Palo Alto Stage A source foundation

Stage A keeps the existing ElementTree parser, domain models, and section registry. It consolidates source extraction without introducing a second schema or parser layer.

## Implemented

- One streaming entry point and one XML frame stack; the DOM extraction path and `streaming` switch are removed.
- Completed XML nodes are unlinked once no active record extraction needs their subtree. Evidence records retain sanitized Elements and serialize XML on demand rather than caching a second XML string.
- Registry specs prepare generic field readers once, including field mappings and aliases. Complex sections continue to use their custom extractors.
- Extraction assigns each inventory record a stable per-analysis `record_id`. Direct typed models carry the matching ID in excluded source metadata; accounting derives direct associations from those models instead of keeping a second association table on `PANOSConfig`.
- `PANOSConfig` owns extraction accounting. Typed collection counts come from registered sections, and accounting no longer consumes derived views.
- Compact display source order remains in place because Excel and reporting depend on that ordering contract.

## Runtime sample

One local diagnostic run used `integrated_panorama.xml` (4,340 input bytes), five repetitions, Python `tracemalloc`, and the current pipeline including extraction accounting:

| Measurement | Median |
| --- | ---: |
| End-to-end extraction | 37.8 ms |
| Traced peak allocation | 332,803 bytes |
| Traced retained allocation | 278,606 bytes |
| Source inventory records | 25 |
| Serialized XML evidence, when requested | 8,708 bytes |

This is a small-fixture current-state measurement, not a before/after performance claim. Parser time is not separately reported by the current metrics hook. A historical DOM comparison could not be run in this environment because the baseline worktree cannot import the required native sanitizer extension.

## Remaining acceptance work

- `PANSourceIdentity` is still a named tuple that includes `source_order`; consumers have not all moved to a semantic identity plus a separate occurrence key.
- Nested coverage still uses the section-specific `_nested_owner_lookup()` / `_nested_child_status()` fallback for source records represented inside custom-extracted parent models. Direct record ownership is in place for top-level typed extraction, but the nested fallback has not yet been replaced by extractor-time associations.
- Complete old-DOM semantic parity is unavailable after removing that implementation; current fixture and consumer tests are the available regression checks.

These items remain Stage A gaps and should be closed before describing the source foundation as fully complete.
