import type { ConversionMappingField } from './types'

export function conversionLabel(value: string) {
  return value.replace(/[_-]+/g, ' ').replace(/^./, letter => letter.toUpperCase())
}

/** Preserve backend-owned option paths and typed values, including false and zero. */
export function mappingPatch(fields: ConversionMappingField[], valueFor: (field: ConversionMappingField) => unknown) {
  const patch: Record<string, unknown> = Object.create(null)
  for (const field of fields) {
    const path = field.mapping_path?.length ? field.mapping_path : [field.key]
    let node = patch
    for (const key of path.slice(0, -1)) {
      if (!Object.hasOwn(node, key)) node[key] = Object.create(null)
      node = node[key] as Record<string, unknown>
    }
    const value = valueFor(field)
    node[path[path.length - 1]] = value === '' || value === undefined ? null : value
  }
  return patch
}
