\# Windows Event Log Detector



A small detection tool for Windows, built with Python and PowerShell.



\## What it detects

\- \*\*Encoded PowerShell\*\* (MITRE ATT\&CK T1059.001): a Sigma-style rule run against Sysmon process events

\- \*\*Possible account compromise\*\* (T1110, T1136.001): 5+ failed logins, then a success, then a new administrator account



\## Requirements

Windows, Python 3, Sysmon, and PowerShell run as Administrator.



&#x20;   python -m pip install -r requirements.txt



The correlation check also needs auditing turned on:



&#x20;   auditpol /set /subcategory:"Logon" /success:enable /failure:enable

&#x20;   auditpol /set /subcategory:"User Account Management" /success:enable

&#x20;   auditpol /set /subcategory:"Security Group Management" /success:enable



\## Usage

Encoded PowerShell:



&#x20;   powershell -ExecutionPolicy Bypass -File .\\export.ps1

&#x20;   python .\\detect.py



Attack chain. `test\_chain.ps1` creates and then removes temporary local accounts, so run it only on your own PC or a VM.



&#x20;   powershell -ExecutionPolicy Bypass -File .\\test\_chain.ps1

&#x20;   powershell -ExecutionPolicy Bypass -File .\\export\_security.ps1

&#x20;   python .\\correlate.py



\## Limitations

\- Supports only part of Sigma: exact match, `contains`, `startswith`, `endswith`, `re`, and `and` conditions

\- Correlation is based on timing, so it does not prove the compromised account created the admin

\- Tested only with my own simulated events; false positive rate not measured

\- Reads exported logs, not live events

