/** Single unified API client for /api/conversion. */

import type {
  ConversionPair,
  ConversionResult,
  PatchConversionRequest,
  StartConversionRequest,
} from './types'

async function readError(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { error?: string }
    if (body && typeof body.error === 'string' && body.error.trim()) {
      return body.error
    }
  } catch {
    // Fall through to generic HTTP error message.
  }
  return `Request failed (${response.status})`
}

export async function listConversionPairs(sourceVendor?: string): Promise<ConversionPair[]> {
  const query = sourceVendor ? `?source_vendor=${encodeURIComponent(sourceVendor)}` : ''
  const response = await fetch(`/api/conversion/pairs${query}`, { credentials: 'same-origin' })
  if (!response.ok) {
    throw new Error(await readError(response))
  }
  const data = (await response.json()) as { pairs?: ConversionPair[] }
  return data.pairs ?? []
}

export async function startConversion(request: StartConversionRequest): Promise<ConversionResult> {
  const response = await fetch('/api/conversion', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
  })
  if (!response.ok) {
    throw new Error(await readError(response))
  }
  return (await response.json()) as ConversionResult
}

export async function patchConversion(
  conversionId: string,
  request: PatchConversionRequest,
): Promise<ConversionResult> {
  const response = await fetch(`/api/conversion/${encodeURIComponent(conversionId)}`, {
    method: 'PATCH',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
  })
  if (!response.ok) {
    throw new Error(await readError(response))
  }
  return (await response.json()) as ConversionResult
}

export async function getConversionResult(conversionId: string): Promise<ConversionResult> {
  const response = await fetch(`/api/conversion/${encodeURIComponent(conversionId)}/result`, {
    credentials: 'same-origin',
  })
  if (!response.ok) {
    throw new Error(await readError(response))
  }
  return (await response.json()) as ConversionResult
}

export async function exportConversion(
  conversionId: string,
  revision: number,
  format: 'commands' | 'bundle' | 'report' = 'commands',
): Promise<{ blob: Blob; filename: string }> {
  const url = `/api/conversion/${encodeURIComponent(conversionId)}/export?revision=${encodeURIComponent(String(revision))}&format=${encodeURIComponent(format)}`
  const response = await fetch(url, { credentials: 'same-origin' })
  if (!response.ok) {
    throw new Error(await readError(response))
  }
  const disposition = response.headers.get('Content-Disposition') || ''
  const match = /filename="([^"]+)"/.exec(disposition)
  const fallback = format === 'bundle' ? 'conversion.zip' : format === 'report' ? 'conversion_report.json' : 'converted_config.txt'
  return {
    blob: await response.blob(),
    filename: match?.[1] || fallback,
  }
}

export async function deleteConversion(conversionId: string): Promise<void> {
  await fetch(`/api/conversion/${encodeURIComponent(conversionId)}`, {
    method: 'DELETE',
    credentials: 'same-origin',
  })
}
