Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4732; StartTime=(Get-Date).AddHours(-1)} |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    $h = [ordered]@{ EventID = $_.Id; Time = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffff") }
    foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    [pscustomobject]$h
  } | ConvertTo-Json | Set-Content -Encoding utf8 security.json
