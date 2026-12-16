# Lifecycle snapshot maintenance

Run from repository root using the prepared Python environment, with src on PYTHONPATH:

```powershell
$env:PYTHONPATH = "src"
.venv\Scripts\python.exe scripts/maintenance/refresh_lifecycle.py
.venv\Scripts\python.exe scripts/maintenance/refresh_lifecycle.py --write
```

The first command is a dry run. The second updates bundled FortiOS branch dates, Fortinet RSS release information and secondary PAN-OS firmware data. Review the diff before committing. Source failures return a nonzero status and preserve existing values for the failed source. The scheduled workflow uploads candidate JSON for review; it does not automatically commit data to main.

Official hardware, support policy, compatibility matrices and Cisco ASA announcements still require independent verification. Do not infer recommended firmware or patch compatibility from a branch number. Runtime checks use a separate writable JSON cache, never these packaged files. No customer data is sent to the public feeds.
