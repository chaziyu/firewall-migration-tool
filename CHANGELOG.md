# Changelog

## 0.0.10

- Wait for a readable frontend entry file before the native launcher receives backend readiness. Report startup failures with the launcher log location.
- Stage desktop installers in unique per-user attempts after SHA-256 and configured Authenticode verification. Keep the app running until the native updater acknowledges handoff.
- Add a native update progress helper. It waits for the old processes, verifies the staged installer again, runs Inno Setup, reopens the app, and waits for React to render before closing.
- Package the updater helper in both desktop build variants.
