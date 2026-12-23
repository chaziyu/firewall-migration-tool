export function windowAround(stamp: string, minutes: number) {
  // Wall-clock arithmetic only. The source timezone remains unknown.
  const time = Date.parse(stamp.replace(' ', 'T') + 'Z')
  if (!Number.isFinite(time)) return { start: '', end: '' }
  const format = (value: number) => new Date(value).toISOString().slice(0, 19)
  return { start: format(time - minutes * 60000), end: format(time + minutes * 60000) }
}
