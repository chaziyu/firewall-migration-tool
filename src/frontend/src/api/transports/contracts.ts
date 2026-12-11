export type ApiRequest = {
  path: string
  init?: RequestInit
}

export type ApiJsonResult = {
  status: number
  ok: boolean
  headers: Headers
  data: unknown
}

export type ApiTransportResult = Response | ApiJsonResult

export interface ApiTransport {
  request(request: ApiRequest): Promise<ApiTransportResult>
  upload(request: ApiRequest): Promise<ApiTransportResult>
  download(request: ApiRequest): Promise<ApiTransportResult>
  cancel?(taskId: string): Promise<void>
}
