import type { ApiRequest, ApiTransport } from './contracts.ts'

export const httpTransport: ApiTransport = {
  request: ({ path, init = {} }: ApiRequest) => fetch(path, init),
  upload: ({ path, init = {} }: ApiRequest) => fetch(path, init),
  download: ({ path, init = {} }: ApiRequest) => fetch(path, init),
}
