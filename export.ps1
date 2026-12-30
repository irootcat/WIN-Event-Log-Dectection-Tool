Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 500 |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    $h = [ordered]@{}
    foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    [pscustomobject]$h
  } | ConvertTo-Json | Set-Content -Encoding utf8 events.json
