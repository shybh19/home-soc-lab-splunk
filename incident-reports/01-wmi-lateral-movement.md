# Incident Report 01 — WMI Lateral Movement Detection

|Field|Value|
|-|-|
|**Date**|2026-12-18|
|**Source**|Kali Linux — `10.0.2.15`|
|**Target**|win11-victim / `DESKTOP-K1U0N63` — `10.0.2.4`|
|**Target Account**|labuser (local Administrator-group member)|
|**Activity Observed**|Remote command execution via WMI, using valid credentials|
|**Tool Used**|Impacket `wmiexec.py`|
|**Command**|`python3 wmiexec.py labuser:<password>@10.0.2.4`|
|**MITRE ATT\&CK**|T1047 — Windows Management Instrumentation|

## 

## 1\. Triage

The target account `labuser` is a member of the local Administrators group, and the activity used **valid, correct credentials** rather than guessed ones — there is no brute-force pattern here, which means this incident requires different handling than a Hydra-style attack. The presence of `EventCode=4672` (special privileges assigned) immediately alongside a logon from a non-local source IP is a strong indicator of legitimate-looking but suspicious administrative access, worth escalating to full investigation.

## 

## 2\. Scope — Who, What, When

|Field|Value|
|-|-|
|Source IP|`10.0.2.15` (Kali)|
|Target host|`DESKTOP-K1U0N63` (agent-equivalent: win11-victim, `10.0.2.4`)|
|Target account|labuser|
|Attack start (Kali)|2026-12-18, 08:34:27 IST|
|First correlated Windows event|08:34:56 (first `cmd.exe` spawned by `WmiPrvSE.exe`)|
|Last correlated Windows event|08:35:37 (`systeminfo` command)|



**Screenshot — Kali attack output (command + full recon results):**
!\[Kali attack output](kali-attack-output.png)

## 

## 3\. Correlation

Three separate Windows Security event types were correlated by timestamp and **shared Logon ID (`0x3383F2`)** to reconstruct a single coherent session:

### 

### a) Logon event (4624)

* `Logon\\\_Type`: 3 (network logon — consistent with WMI/SMB)
* `Account\\\_Name`: labuser, `Account\\\_Domain`: DESKTOP-K1U0N63
* `Authentication\\\_Package`: NTLM
* `Source\\\_Network\\\_Address`: 10.0.2.15 (Kali)
* `Source\\\_Port`: 54314
* `Elevated\\\_Token`: Yes
* `Logon\\\_ID`: 0x3383F2



**Screenshots — 4624 logon event:**
!\[4624 overview](splunk-4624-logon-list.png)
!\[4624 detail 1](splunk-4624-detail-1.png)
!\[4624 detail 2](splunk-4624-detail-2.png)

### 

### b) Special privileges assigned (4672)

* Same `Logon\\\_ID`: 0x3383F2 — confirming this is the **same session** as the 4624 event above
* Privileges granted include: `SeSecurityPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege`, `SeDebugPrivilege`, `SeLoadDriverPrivilege`, `SeImpersonatePrivilege`, and others — a very high-privilege set, consistent with full local administrator rights



**Screenshots — 4672 privilege use:**
!\[4672 overview](splunk-4672-overview.png)
!\[4672 detail](splunk-4672-detail.png)

### 

### c) Process creation (4688), filtered to the attack's signature

Searching specifically for processes whose parent (`Creator\\\_Process\\\_Name`) was `WmiPrvSE.exe` revealed the complete command timeline:

|Time|Command Line|
|-|-|
|08:34:56.503|`cmd.exe /Q /c cd \\\\ 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\\\\_\\\_1797563095.2625132 2>\\\&1`|
|08:34:58.052|`cmd.exe /Q /c cd  1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\\\\_\\\_1797563095.2625132 2>\\\&1`|
|08:35:09.979|`cmd.exe /Q /c whoami 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\\\\_\\\_1797563095.2625132 2>\\\&1`|
|08:35:16.130|`cmd.exe /Q /c hostname 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\\\\_\\\_1797563095.2625132 2>\\\&1`|
|08:35:26.005|`cmd.exe /Q /c ipconfig 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\\\\_\\\_1797563095.2625132 2>\\\&1`|
|08:35:37.314|`cmd.exe /Q /c systeminfo 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\\\\_\\\_1797563095.2625132 2>\\\&1`|



The parent-child relationship (`WmiPrvSE.exe` → `cmd.exe`) combined with the output-redirection pattern to a temporary file on the `ADMIN$` share is a well-documented signature of Impacket-style WMI execution tools, distinguishing this from a user manually running these same commands at a console.

**Screenshot — full command timeline:**
!\[4688 command timeline](splunk-4688-command-timeline.png)

## 

## 4\. True Positive / False Positive

**Verdict:** True Positive — successful, self-generated lab activity simulating lateral movement.

**Reasoning:** The source IP does not match the victim machine itself, the logon type (network) and authentication details are consistent with a remote tool rather than console use, and the command timeline directly matches the recon commands executed. The correlated Logon ID across 4624 and 4672 removes any doubt these events belong to the same session.

## 

## 5\. Impact Assessment

**This incident differs meaningfully from the earlier Hydra brute-force and wrong-password incidents: this attack succeeded.**

* The attacker successfully authenticated with valid credentials and executed commands with full administrative privileges.
* Reconnaissance was performed: `whoami`, `hostname`, `ipconfig`, and `systeminfo` — information that in a real environment would reveal usernames, network configuration, and OS/patch level useful for further attack planning.
* No malware file was dropped (by design — this is a "living off the land" technique), which makes it harder to detect via file-based antivirus and relies on behavioral/log-based detection instead.
* Given admin-level access, a real attacker at this point could have created accounts, installed persistence, or moved to other machines on the network — this was not attempted in the lab exercise, but was within the attacker's demonstrated capability.

**Classification: contained, but a genuine compromise occurred** — a materially higher severity than either prior incident in this lab series.

## 

## 6\. Containment

Because the attacker used **valid, correct credentials** rather than a guessed password, blocking the source IP alone is insufficient — the credential itself must be treated as compromised.

**Credential reset:**

```powershell
net user labuser <new-password>
```

**Screenshot:**
!\[Password reset](containment-password-change.png)

**Network block (secondary measure):**

```powershell
New-NetFirewallRule -DisplayName "Block-Kali-Lateral-Movement" -Direction Inbound -RemoteAddress 10.0.2.15 -Action Block
```

**Screenshot:**
!\[Firewall rule created](containment-firewall-block.png)

## 

## 7\. Eradication

Checked for evidence the attacker left anything behind, given the level of access obtained:

|Check|Result|
|-|-|
|Local user accounts (`Get-LocalUser`)|No unexpected accounts — Administrator, DefaultAccount, Guest, WDAGUtilityAccount all disabled as expected; labuser enabled (the account in legitimate use)|
|Scheduled tasks (`Get-ScheduledTask`, non-disabled)|Only standard built-in/Microsoft tasks (Edge update, OneDrive, .NET NGEN, compatibility/telemetry tasks, BitLocker, etc.) — nothing unrecognized|
|Running services (`Get-Service`)|Only standard Windows services|
|Registry Run keys (`HKLM`/`HKCU`)|`HKLM`: Windows Security health tray icon (standard). `HKCU`: OneDrive autostart (standard). No unauthorized persistence entries|
|**WMI event subscription persistence** (`Get-WmiObject -Namespace root\\\\subscription -Class \\\_\\\_EventFilter`)|**Empty result — no WMI-based persistence found.** This check was specifically included because the attack vector itself was WMI, making this a realistic and relevant persistence mechanism to rule out|



**Screenshots:**
!\[Local accounts](eradication-local-accounts.png)
!\[Scheduled tasks](eradication-scheduled-tasks.png)
!\[Running services](eradication-running-services.png)
!\[Registry run keys](eradication-registry-runkeys.png)
!\[WMI persistence check](eradication-wmi-persistence-check.png)

**Conclusion:** no evidence of persistence or further compromise — the attacker's activity was limited to the reconnaissance commands captured above.

## 

## 8\. Recovery

* Confirmed `labuser`'s new password is in effect and the account remains usable.
* Confirmed the Splunk Universal Forwarder remained healthy and continued reporting throughout the incident and response.

## 

## 9\. Root Cause \& Hardening

Unlike the earlier brute-force incident (where the root cause was weak account protections), the true root cause here was **configuration weakness, not a guessed password**:

1. **`labuser` carries full local administrator rights** as a standard, daily-use account — a violation of least-privilege practice. A real environment should use a separate, dedicated admin account rather than granting admin rights to the account used for everyday login.
2. **UAC Remote Restrictions had been disabled** (`LocalAccountTokenFilterPolicy = 1`) earlier in this lab series to allow WMI execution to work during testing. This setting is a genuine security boundary in real deployments, and leaving it disabled would allow this exact attack technique against any local admin account, not just a deliberately weakened one for lab purposes.

**Hardening action taken — reverted the weakened setting:**

```powershell
Remove-ItemProperty -Path "HKLM:\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Policies\\\\System" -Name "LocalAccountTokenFilterPolicy"
```

**Screenshot:**
!\[UAC policy reverted](hardening-revert-uac-policy.png)

## 

## 10\. Lessons Learned

* A brute-force attack (loud, easy to detect via failed-logon alerts) and a lateral-movement attack using valid credentials (quiet, uses legitimate Windows functionality) require **different detection strategies**. The second kind cannot be caught by watching for failed logons — it requires correlating *successful* logons, privilege use, and process creation patterns together.
* The `WmiPrvSE.exe → cmd.exe` parent-child relationship, combined with `ADMIN$` output redirection in the command line, is a specific, learnable detection pattern for this class of attack tool (Impacket-style WMI execution) — this is a concrete, reusable piece of analyst knowledge, not just "something bad happened."
* Environmental issues (missing audit policy, timezone mismatch) can completely hide real evidence even when a SIEM is technically "working" — always verify audit policies are actually capturing what you expect, and confirm your analysis timezone matches the environment being investigated, before concluding evidence doesn't exist.
* Forgetting to revert containment actions from a previous incident (the earlier `Block-Kali-Attacker` firewall rule) caused unrelated connectivity problems during this exercise — a realistic reminder that cleanup after incident response matters.

## 

## 11\. Summary

A simulated attacker with valid local-administrator credentials (`labuser`) used Impacket's `wmiexec.py` to remotely execute reconnaissance commands (`whoami`, `hostname`, `ipconfig`, `systeminfo`) on `win11-victim` via Windows' built-in WMI service — a "living off the land" technique leaving no malware file on disk. The activity was identified in Splunk by correlating a network logon (4624), privilege use (4672), and process creation events (4688) sharing a common Logon ID, with the exact commands recovered from the `Process\\\_Command\\\_Line` field. Unlike this lab's earlier brute-force incident, this attack **succeeded** in achieving code execution, though it was limited to reconnaissance. Response included an immediate credential reset, a network-level block, thorough eradication checks (all clean, including a specific check for WMI-based persistence), and reversion of the configuration weakness (disabled UAC Remote Restrictions) that had enabled the attack.

