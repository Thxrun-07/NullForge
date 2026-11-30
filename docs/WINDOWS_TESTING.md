# Windows Path-Security Testing

NullForge includes a Windows-only regression for NTFS junction/reparse-point escapes:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest -q -rs tests/test_tool_dispatcher.py -k windows_junction
```

The test attempts to create a directory junction with `mklink /J`, then verifies that `PathAuthority` rejects access through it before the backend is invoked. It is marked Windows-only and can also skip if the host cannot create the junction. A skip means the behavior was not exercised on that host; it is not a pass claim for junction handling.

This repository's current Linux test run skips the Windows junction test. The Windows-specific test should be run on a Windows/NTFS machine or CI runner before making a platform-specific validation claim. Python audit hooks and local Shadow Directory isolation remain **WEAK ISOLATION** on Windows too; use an available OS/container isolation boundary for hostile targets.
