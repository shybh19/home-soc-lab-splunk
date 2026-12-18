# Home SOC Lab — Splunk Edition

A second home SOC (Security Operations Center) lab built in VirtualBox, this time using **Splunk Enterprise** as the SIEM instead of Wazuh, monitoring a **Windows 11 endpoint** attacked from **Kali Linux**. Built to practice a different SIEM platform and a more advanced attack technique: **WMI-based lateral movement** using stolen/known credentials, rather than password-guessing.

!\[Architecture diagram](architecture-diagram.png)

## 

## Overview

|Component|Role|
|-|-|
|**Kali Linux**|Attacker machine — runs the lateral movement tool (Impacket `wmiexec`)|
|**Windows 11**|Victim endpoint — target of the attack, forwards logs via Splunk Universal Forwarder|
|**Splunk Enterprise (Ubuntu)**|SIEM server — receives forwarded logs, indexed and searchable via SPL|
|**Dashboard**|Browser-based analyst view, reached from the host laptop via port forwarding|

All machines run on an isolated VirtualBox NAT Network, separate from the host machine's own network.

## 

## Tools Used

* VirtualBox
* Splunk Enterprise (SIEM) + Splunk Universal Forwarder
* Kali Linux
* Impacket (`wmiexec.py`) — WMI-based remote command execution

## 

## What I Practiced

* Deploying Splunk Enterprise from scratch on Ubuntu.
* Installing and configuring the Splunk Universal Forwarder on a Windows endpoint, including Windows Event Log inputs
* Simulating a **realistic post-compromise technique**: WMI-based lateral movement with valid credentials (MITRE T1047), rather than a noisy brute-force attempt
* Troubleshooting real Windows access-control behavior encountered mid-attack: UAC Remote Restrictions blocking a genuine local admin account from remote WMI execution, and fixing it via `LocalAccountTokenFilterPolicy`
* Correlating multiple event types (4624 logon, 4672 privilege use, 4688 process creation) by shared Logon ID to reconstruct a single coherent attack timeline in Splunk's search language (SPL)
* Reading raw `Process\\\_Command\\\_Line` data to recover the attacker's exact commands, including recognizing the `WmiPrvSE.exe → cmd.exe` parent-child pattern as a signature of this specific attack tool
* Performing full incident response: containment (credential reset + firewall block), eradication checks (accounts, tasks, services, registry, WMI persistence), and reverting the hardening weakness that enabled the attack

## 

## Setup Guides

* [Splunk server setup](setup/splunk-setup.md)
* [Windows victim \& forwarder setup](setup/windows-victim-setup.md)
* [Kali attacker setup](setup/kali-setup.md)

## 

## Detection Notes

* [Splunk searches (SPL) used for this investigation](detections/splunk-searches.md)

## 

## Incident Reports

* [01 — WMI Lateral Movement Detection](incident-reports/01-wmi-lateral-movement.md)

## 

## Notes

This is a personal learning project built to prepare for SOC L1 analyst roles. All IP addresses shown are internal lab addresses (`10.0.2.x`) on an isolated virtual network.

