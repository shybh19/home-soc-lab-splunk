# Splunk Searches (SPL) Used in This Investigation



Splunk uses its own search language (SPL), different from Wazuh's query syntax used in the companion Wazuh-based lab. These are the searches used to investigate the WMI lateral movement incident.

## 

## Confirm data source and timing



```spl
source="WinEventLog:Security"
```

Broadest check that Security log events are arriving at all from the Windows forwarder.

## 

## Find the logon event (Event ID 4624)



```spl
source="WinEventLog:Security" EventCode=4624 Account\\\\\\\_Name=labuser
```

Looks for successful logons by the targeted account. Key fields checked: `Logon\\\\\\\_Type` (3 = network logon, consistent with WMI/SMB), `Source\\\\\\\_Network\\\\\\\_Address` (the attacker's IP), `Logon\\\\\\\_ID` (used to correlate with other events from the same session).

## 

## Find elevated privilege use (Event ID 4672)



```spl
source="WinEventLog:Security" EventCode=4672 Account\\\\\\\_Name=labuser
```

Fires when an account with administrative rights logs on. The `Logon\\\\\\\_ID` here was checked against the 4624 event's `Logon\\\\\\\_ID` to confirm they belong to the same session.

## 

## Find process creation evidence (Event ID 4688), filtered to the attack's signature



```spl
source="WinEventLog:Security" EventCode=4688 Creator\\\\\\\_Process\\\\\\\_Name="\\\\\\\*WmiPrvSE\\\\\\\*" | table \\\\\\\_time, Process\\\\\\\_Command\\\\\\\_Line
```

This is the most direct evidence: filtering specifically for processes whose **parent** was `WmiPrvSE.exe` (the WMI provider host) surfaces the exact commands run by the attacker, including the `ADMIN$` output-redirection pattern characteristic of Impacket's wmiexec tool — without this filter, these events are buried among hundreds of ordinary background 4688 events.

## 

