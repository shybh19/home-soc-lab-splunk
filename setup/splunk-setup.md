# Splunk Server Setup

## 

## Overview

Splunk Enterprise was installed on a dedicated Ubuntu Server VM, kept separate from the attacker (Kali) and victim (Windows 11) machines, following the same architecture principle as the Wazuh lab: the SIEM, the attacker, and the victim are three distinct machines, never combined.

## 

## Steps

1. Downloaded **Ubuntu Server LTS** and installed it as a VM (`Splunk-vm`) with 3072 MB RAM, 2 CPUs, 25 GB disk, attached to the existing **SOCLab** NAT Network.
2. Downloaded **Splunk Enterprise** (`.deb` package) directly onto the Ubuntu VM via `wget`, using the official command-line download link from splunk.com.
3. Installed it: `sudo apt install ./splunk-<version>-linux-amd64.deb`
4. Started Splunk and created the administrator account:

```
   sudo /opt/splunk/bin/splunk start --accept-license --answer-yes --no-prompt --run-as-root
   ```

5. Configured a **port forwarding rule** on the SOCLab NAT Network (same pattern as the Wazuh dashboard) so the Splunk web UI could be reached from the host laptop's browser:

   * Host IP: `127.0.0.1`, Host Port: `8000` → Guest IP: Splunk VM's IP, Guest Port: `8000`
6. Opened the dashboard at `http://127.0.0.1:8000` (plain HTTP, not HTTPS — Splunk's web UI doesn't use TLS by default).

## 

## Enabling receiving from forwarders

1. In the dashboard: **Settings → Forwarding and receiving → Configure receiving → New Receiving Port**, set to `9997`.

## 



