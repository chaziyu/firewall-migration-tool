export function ErrorBanner({ message }: { message: string }) {
  return <p className="ui-alert ui-alert-danger error-banner" role="alert">{message}</p>
}
