import { httpTransport } from './http.ts'
import type { ApiTransport } from './contracts.ts'

let activeTransport: ApiTransport = httpTransport

export function getApiTransport(): ApiTransport {
  return activeTransport
}

export function setApiTransport(transport: ApiTransport): void {
  activeTransport = transport
}

export function resetApiTransport(): void {
  activeTransport = httpTransport
}

export type { ApiRequest, ApiTransport } from './contracts.ts'
