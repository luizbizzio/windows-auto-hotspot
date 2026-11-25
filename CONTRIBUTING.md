# Contributing to Windows Auto Hotspot

The entry point is [`windows_auto_hotspot.ps1`](windows_auto_hotspot.ps1). Read the [README](README.md) for the one-time Windows setup, install, and uninstall flow.

## Review a change

- Validate PowerShell syntax and use a Windows test system with a supported Wi-Fi adapter and a way to connect and disconnect Ethernet.
- Check hotspot behavior with Ethernet connected, disconnected, and reconnected. Include a boot or scheduled execution test when changing how the script starts.
- Test repeated install or uninstall when changing setup. Verify that any created task or shortcut behaves as documented and is cleaned up when removed.

Include the Windows build, adapter names with identifying details removed, and what happened at each Ethernet transition. Use a local console for tests that can interrupt network access.
