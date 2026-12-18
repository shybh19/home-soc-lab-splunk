# Windows Victim \& Forwarder Setup

## 

## Overview

The same Windows 11 VM used in the Wazuh lab was reused here, with the Wazuh agent stopped (not uninstalled) and a **Splunk Universal Forwarder** installed alongside it, so the machine could serve either lab as needed without conflict.

## 

## Installing the Universal Forwarder

1. Downloaded the **Splunk Universal Forwarder** (Windows 64-bit `.msi`) from splunk.com.
2. Ran the installer: accepted the license, chose default install options, selected "An on-premises Splunk Enterprise instance."
3. Configured the **Receiving Indexer** during install: the Splunk server's IP and port `9997`.

## 

## Configuring Windows Event Log inputs

By default, installing the forwarder does **not** automatically start collecting Windows Event Logs — the inputs have to be explicitly defined. Created `inputs.conf` at:

```
C:\\Program Files\\SplunkUniversalForwarder\\etc\\system\\local\\inputs.conf
```

with:

```
\[WinEventLog://Security]
disabled = 0

\[WinEventLog://System]
disabled = 0

\[WinEventLog://Application]
disabled = 0
```

## 

## Enabling process creation auditing

Windows does not audit process creation (Event ID 4688) by default. Enabled it directly:

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
```

Also enabled full command-line logging in 4688 events (so the actual command text, not just the process name, is captured):

```powershell
New-Item -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" -Force
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" -Name "ProcessCreationIncludeCmdLine\_Enabled" -Value 1 -PropertyType DWord -Force
```



## Note on `labuser`

`labuser` is the original account created during Windows setup and is a member of the local Administrators group by default (the first account created during a standard Windows install is automatically made an admin). This was used deliberately for the attack scenario, to simulate a realistic situation: a standard-looking employee account that happens to carry admin rights — a more interesting and realistic target than the well-known built-in "Administrator" account.

