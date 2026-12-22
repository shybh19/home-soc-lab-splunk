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
source="WinEventLog:Security" EventCode=4624 Account_Name=labuser
```

Looks for successful logons by the targeted account. Key fields checked: `Logon_Type` (3 = network logon, consistent with WMI/SMB), `Source_Network_Address` (the attacker's IP), `Logon_ID` (used to correlate with other events from the same session).

## 

## Find elevated privilege use (Event ID 4672)



```spl
source="WinEventLog:Security" EventCode=4672 Account_Name=labuser
```

Fires when an account with administrative rights logs on. The `Logon_ID` here was checked against the 4624 event's `Logon_ID` to confirm they belong to the same session.

## 

## Find process creation evidence (Event ID 4688), filtered to the attack's signature



```spl
source="WinEventLog:Security" EventCode=4688 Creator_Process_Name="*WmiPrvSE*" | table _time, Process_Command_Line
```

This is the most direct evidence: filtering specifically for processes whose **parent** was `WmiPrvSE.exe` (the WMI provider host) surfaces the exact commands run by the attacker, including the `ADMIN$` output-redirection pattern characteristic of Impacket's wmiexec tool — without this filter, these events are buried among hundreds of ordinary background 4688 events.

## 

