import { saveBlobWithFallback } from '../../platform/desktop/files'

export function download(text: string, name: string, type: string) {
  void saveBlobWithFallback(new Blob([text], { type }), name)
}
