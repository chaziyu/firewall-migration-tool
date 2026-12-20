import type { GenericRequirementInput, UnifiedFieldRole, UnifiedMatchField } from './contracts'
import { extractGenericRequirements } from './normalization'

type Target = 'asa' | 'srx' | 'checkpoint'
type Options = Record<string, unknown>
const PREFIX = 'option:'
const forbidden = new Set(['__proto__', 'constructor', 'prototype'])
const globals: Record<Target, Set<string>> = {
  asa: new Set(['source_vdom', 'target_context', 'target_version', 'target_mode', 'source_timezone', 'target_timezone']),
  srx: new Set(['source_vdom', 'target_context', 'target_version', 'target_mode', 'routing_table', 'timezone']),
  checkpoint: new Set(['source_vdom', 'target_mode', 'management_target', 'management_domain', 'management_api_version', 'policy_package', 'access_layer', 'install_on', 'insertion_relation', 'insertion_anchor', 'target_cleanup_action', 'gaia_target']),
}
const requiredGlobals = new Set(['source_vdom', 'target_context', 'target_version', 'target_mode', 'routing_table', 'management_target', 'management_domain', 'management_api_version'])
const keyFor = (path: string[]) => path.length === 1 ? path[0] : PREFIX + JSON.stringify(path)
const record = (value: unknown): Options => value && typeof value === 'object' && !Array.isArray(value) ? value as Options : {}
const text = (value: unknown): string => value == null ? '' : Array.isArray(value) ? value.join(', ') : String(value)

function getOption(options: Options, path: string[]): unknown {
  let value: unknown = options
  for (const part of path) value = record(value)[part]
  return value
}

function safePath(path: string[]) {
  if (path.some(part => !part || forbidden.has(part))) throw new Error('Invalid target option path')
}

function setOption(options: Options, path: string[], value: unknown) {
  safePath(path)
  let node = options
  for (const part of path.slice(0, -1)) {
    node[part] = record(node[part])
    node = node[part] as Options
  }
  node[path[path.length - 1]] = value
}

function allowedPath(target: Target, path: string[]): boolean {
  if (path.length === 1) return globals[target].has(path[0])
  if (target === 'asa' && path.length === 3 && path[0] === 'nat_evidence' && path[2] === 'return_routing_confirmed') return true
  if (path.length === 4 && path[0] === 'interfaces') return target === 'asa'
    ? ['interface', 'nameif', 'security_level'].includes(path[3])
    : target === 'srx' && ['target_interface', 'unit'].includes(path[3])
  return target === 'srx' && path.length === 3 && ['zones', 'interface_zones'].includes(path[0])
}

/** Translate typed option paths, not opaque planner decision IDs. */
export function buildFortigateTargetOptions(target: Target, base: Options, values: Record<string, string>): Options {
  const options = JSON.parse(JSON.stringify(base)) as Options
  for (const [key, raw] of Object.entries(values)) {
    const value = raw.trim()
    if (!value) continue
    let path: string[]
    if (key.startsWith(PREFIX)) {
      const decoded: unknown = JSON.parse(key.slice(PREFIX.length))
      if (!Array.isArray(decoded) || decoded.some(part => typeof part !== 'string')) throw new Error('Invalid target option path')
      path = decoded as string[]
      if (!allowedPath(target, path)) throw new Error('Unsupported target option')
    } else {
      path = key.split('.')
      if (!allowedPath(target, path)) continue
    }
    safePath(path)
    const leaf = path[path.length - 1]
    if (leaf === 'security_level' || leaf === 'unit') {
      const limit = leaf === 'security_level' ? 100 : 16385
      if (!/^\d+$/.test(value) || Number(value) > limit) throw new Error(leaf === 'unit' ? 'Logical unit must be an integer from 0 to 16385' : 'Security level must be an integer from 0 to 100')
      setOption(options, path, Number(value))
    } else if (leaf === 'return_routing_confirmed') {
      if (value !== 'true' && value !== 'false') throw new Error('Select explicit NAT return-routing evidence')
      setOption(options, path, value === 'true')
    } else if (leaf === 'install_on') {
      setOption(options, path, value.split(',').map(part => part.trim()).filter(Boolean))
    } else setOption(options, path, value)
  }
  // Partial composite inputs must not become invalid mapping objects.
  if (target !== 'checkpoint') {
    const scope = options.source_vdom
    for (const [vdom, mappings] of Object.entries(record(options.interfaces))) {
      const rows = record(mappings)
      for (const [name, raw] of Object.entries(rows)) {
        const row = record(raw)
        const complete = target === 'asa'
          ? Boolean(row.interface && row.nameif && Number.isInteger(row.security_level))
          : Boolean(row.target_interface && Number.isInteger(row.unit))
        if (vdom !== scope || !complete) delete rows[name]
      }
    }
    if (target === 'srx') for (const family of ['zones', 'interface_zones']) {
      for (const vdom of Object.keys(record(options[family]))) if (vdom !== scope) delete record(options[family])[vdom]
    }
    if (target === 'asa') for (const key of Object.keys(record(options.nat_evidence))) {
      try { if (JSON.parse(key)[0] !== scope) delete record(options.nat_evidence)[key] } catch { delete record(options.nat_evidence)[key] }
    }
  }
  return options
}

export function fortigateTargetFields(target: Target, requirements: GenericRequirementInput[] | undefined, values: Record<string, string>, options: Options, proposals: Array<{ source_vdom: string; source_name: string; value: unknown }> = []): UnifiedMatchField[] {
  const fields: UnifiedMatchField[] = []
  const legacy: GenericRequirementInput[] = []
  const scope = String(options.source_vdom || values.source_vdom || '')
  for (const req of requirements ?? []) {
    if (!req.key.startsWith('[') && !(target === 'checkpoint' && req.key.startsWith('checkpoint:'))) { legacy.push(req); continue }
    const field = req.target_field || ''
    const kind = req.source_kind || ''
    const vdom = req.source_vdom || ''
    const name = req.source_name || ''
    const add = (path: string[], role: UnifiedFieldRole, label: string, required: boolean, suggestion?: unknown, choices?: string[]) => {
      safePath(path)
      const key = keyFor(path)
      const fallback = getOption(options, path)
      const initial = values[key] ?? (text(fallback) || text(suggestion))
      fields.push({
        key, label, value: initial, choices: choices?.length ? choices : undefined,
        scope: path.length > 1 ? vdom || undefined : undefined,
        sourceName: name || undefined,
        groupKind: role !== 'value' ? 'mapping' : 'global', fieldRole: role,
        required, autoSuggest: false,
        ...(suggestion != null && !text(fallback) && !values[key] ? { autoFilled: true, suggestionReason: 'Backend placement proposal; verify against the target.' } : {}),
      })
    }
    if (globals[target].has(field) && (kind === 'source' || kind === 'target' || target === 'checkpoint')) {
      const defaultChoice = requiredGlobals.has(field) && req.choices?.length === 1 ? req.choices[0] : undefined
      add([field], 'value', req.label || field, requiredGlobals.has(field), text(req.value) || defaultChoice, req.choices)
    } else if (scope && vdom === scope && target === 'asa' && kind === 'interface' && field === 'asa_interface') {
      const proposal = record(proposals.find(row => row.source_vdom === vdom && row.source_name === name)?.value)
      add(['interfaces', vdom, name, 'interface'], 'target_interface', 'Target interface', false, proposal.interface)
      add(['interfaces', vdom, name, 'nameif'], 'nameif', 'Nameif', false, proposal.nameif)
      add(['interfaces', vdom, name, 'security_level'], 'security_level', 'Security level (0–100)', false)
    } else if (scope && vdom === scope && target === 'srx' && kind === 'interface' && field === 'target_interface') {
      add(['interfaces', vdom, name, 'target_interface'], 'target_interface', 'Target interface', false)
      add(['interfaces', vdom, name, 'unit'], 'unit', 'Logical unit (0–16385)', false)
    } else if (scope && vdom === scope && target === 'srx' && field === 'target_zone' && ['zone', 'interface'].includes(kind)) {
      add([kind === 'zone' ? 'zones' : 'interface_zones', vdom, name], 'target_zone', 'Target security zone', false)
    } else if (scope && vdom === scope && target === 'asa' && field === 'nat_return_routing') {
      add(['nat_evidence', req.key, 'return_routing_confirmed'], 'value', 'NAT policy ' + name + ' — return routing confirmed?', false, req.value, ['true', 'false'])
    }
  }
  return [...fields, ...extractGenericRequirements(legacy, values)]
}
