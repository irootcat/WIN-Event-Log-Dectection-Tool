$pw   = "Aa1!" + [guid]::NewGuid().ToString('N').Substring(0,16)
$good = ConvertTo-SecureString $pw -AsPlainText -Force
$bad  = ConvertTo-SecureString "wrong-password" -AsPlainText -Force
function Try-Logon($secure) {
  $cred = [pscredential]::new("$env:COMPUTERNAME\dettest", $secure)
  Start-Process cmd.exe '/c exit' -Credential $cred -WorkingDirectory C:\Windows -WindowStyle Hidden
}
try {
  New-LocalUser dettest -Password $good | Out-Null
  1..5 | ForEach-Object { try { Try-Logon $bad } catch {} }
  Try-Logon $good
  New-LocalUser dettest2 -Password $good -Disabled | Out-Null
  Add-LocalGroupMember -SID S-1-5-32-544 -Member dettest2
}
finally {
  Remove-LocalUser dettest, dettest2 -ErrorAction SilentlyContinue
}
