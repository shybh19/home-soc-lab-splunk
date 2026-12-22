# Kali Linux (Attacker) Setup

## 

## Overview

The same Kali VM from the Wazuh lab was reused here, on the same SOCLab NAT Network, this time running **Impacket's `wmiexec.py`** instead of Hydra — a deliberate shift from a noisy credential-guessing attack to a quieter, more realistic post-compromise technique.

## 

## Tool: Impacket (`wmiexec.py`)

Already installed via `python3-impacket`. The runnable example script was located at:

```
/usr/share/doc/python3-impacket/examples/wmiexec.py
```

## 

## Why this attack technique

Unlike Hydra's brute-force password guessing, `wmiexec.py` simulates an attacker who **already has valid credentials** (from an earlier compromise, phishing, credential reuse, etc.) and uses Windows' own built-in WMI (Windows Management Instrumentation) service to run commands remotely — without dropping any malware file on disk. This is a real, well-documented technique (MITRE ATT\&CK **T1047 — Windows Management Instrumentation**) and is meaningfully harder to detect than a brute-force attack, since it uses legitimate Windows functionality rather than an obviously malicious tool signature.

## 

## How it works, mechanically

`wmiexec.py` creates a hidden `cmd.exe` process on the target via WMI, which runs the supplied command and redirects its output to a temporary file on the target's own `ADMIN$` administrative share; the tool then reads that file back over SMB and deletes it. This means Windows logs show `cmd.exe` being spawned with `WmiPrvSE.exe` (the WMI provider host) as its parent process, and the command line includes a distinctive output-redirection pattern (`1> \127.0.0.1\ADMIN$\...`).

## 

## Command used

```bash
python3 /usr/share/doc/python3-impacket/examples/wmiexec.py labuser:<password>@10.0.2.4
```

Once connected, standard post-compromise reconnaissance commands were run:

```
whoami
hostname
ipconfig
systeminfo
```

