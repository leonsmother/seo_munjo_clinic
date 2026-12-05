# Tests the hardened backend on AWS. Run from PowerShell on your laptop:
#   powershell -ExecutionPolicy Bypass -File .\test-backend.ps1
# The rate-limit test runs last: afterwards, failed logins from your IP are
# blocked for 15 minutes (correct logins too), so wait before logging in again.

$Base = "https://63.187.201.165"
$Region = "eu-central-1"

# Caddy's certificate is self-signed: accept it for this test only
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }

$script:pass = 0; $script:fail = 0
function Check($name, $ok, $detail) {
    if ($ok) { $script:pass++; Write-Host "PASS  $name" -ForegroundColor Green }
    else     { $script:fail++; Write-Host "FAIL  $name   ($detail)" -ForegroundColor Red }
}

# Sends a request and returns @{Status; Body}, without throwing on 4xx/5xx
function Call($method, $path, $body = $null, $session = $null, $headers = @{}) {
    $p = @{ Method = $method; Uri = "$Base$path"; UseBasicParsing = $true; Headers = $headers }
    if ($body -ne $null) { $p.Body = ($body | ConvertTo-Json -Compress); $p.ContentType = "application/json" }
    if ($session -ne $null) { $p.WebSession = $session }
    try {
        $r = Invoke-WebRequest @p
        return @{ Status = [int]$r.StatusCode; Body = $r.Content; Headers = $r.Headers }
    } catch {
        $resp = $_.Exception.Response
        if ($resp -eq $null) { return @{ Status = 0; Body = $_.Exception.Message; Headers = @{} } }
        # Windows PowerShell 5.1 keeps the error body in ErrorDetails; the stream is often already read
        $text = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { "" }
        if (-not $text) {
            try { $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } catch { $text = "" }
        }
        return @{ Status = [int]$resp.StatusCode; Body = $text; Headers = $resp.Headers }
    }
}

function Login($user, $pw) {
    $s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $r = Call POST "/api/login" @{ username = $user; password = $pw } $s
    return @{ R = $r; S = $s }
}

# Next open day (not Friday), a few days ahead
$d = (Get-Date).AddDays(3); if ($d.DayOfWeek -eq 'Friday') { $d = $d.AddDays(1) }
$goodDate = $d.ToString("yyyy-MM-dd")
$friday = (Get-Date).AddDays(1); while ($friday.DayOfWeek -ne 'Friday') { $friday = $friday.AddDays(1) }

Write-Host "Reading the staff passwords from Parameter Store..."
$adminPw = aws ssm get-parameter --region $Region --name /seo-munjo-clinic/seed_admin_password --with-decryption --query Parameter.Value --output text
$recepPw = aws ssm get-parameter --region $Region --name /seo-munjo-clinic/seed_reception_password --with-decryption --query Parameter.Value --output text
if (-not $adminPw) { Write-Host "Could not read the passwords. Did terraform apply finish?" -ForegroundColor Red; exit 1 }

Write-Host "`n--- Basics ---"
$r = Call GET "/api/health"
if ($r.Status -eq 0) { Start-Sleep -Seconds 1; $r = Call GET "/api/health" }   # first HTTPS call on Windows can fail once
Check "Site is up over HTTPS" ($r.Status -eq 200) "$($r.Status) $($r.Body)"

Write-Host "`n--- Login (fixes 1, 3, 6, 8) ---"
$bad = Login "admin" "admin123"
Check "Old password admin123 no longer works" ($bad.R.Status -eq 401) $bad.R.Status
$unknown = Login "nobody" "whatever"
Check "Wrong user and wrong password give the same message" (($bad.R.Body -eq $unknown.R.Body) -and ($bad.R.Body -match "Invalid username or password")) "$($bad.R.Body) / $($unknown.R.Body)"
$admin = Login "admin" $adminPw
Check "Admin logs in with the new password" ($admin.R.Status -eq 200) $admin.R.Status
Check "Login reply contains no password" (-not ($admin.R.Body -match "password")) $admin.R.Body
$me = Call GET "/api/me" $null $admin.S
Check "Session works after login" ($me.Body -match '"role":"admin"') $me.Body

Write-Host "`n--- Need-to-know (fix 9) ---"
$p = Call GET "/api/patients" $null $admin.S
Check "Doctor sees medical notes" ($p.Body -match '"notes"') $p.Body.Substring(0, [Math]::Min(120, $p.Body.Length))
Check "Doctor never sees national IDs" (-not ($p.Body -match 'nationalId')) "nationalId present"
$recep = Login "reception" $recepPw
$p2 = Call GET "/api/patients" $null $recep.S
Check "Reception sees no notes or birth dates" (($p2.Status -eq 200) -and -not ($p2.Body -match '"notes"|"dob"|nationalId')) $p2.Body.Substring(0, [Math]::Min(120, $p2.Body.Length))

Write-Host "`n--- Appointment list (fix 4) ---"
$a = Call GET "/api/appointments"
Check "Visitors can't list appointments" ($a.Status -eq 401) $a.Status
$a2 = Call GET "/api/appointments" $null $admin.S
Check "Staff can list appointments" ($a2.Status -eq 200) $a2.Status
$an = Call GET "/api/appointments/anonymized"
Check "Public k-anonymous list still works" ($an.Status -eq 200 -and $an.Body -match '"k":3') $an.Status

Write-Host "`n--- Booking checks (fixes 2, 5, 10) ---"
$good = @{ name = "Test Patient"; phone = "01000000000"; service = "Root Canal"; date = $goodDate; time = "11:00"; consent = $true }
function Variant($changes) { $b = $good.Clone(); foreach ($k in $changes.Keys) { $b[$k] = $changes[$k] }; return $b }
$r = Call POST "/api/appointments" (Variant @{ date = "3037-01-23" });               Check "Year 3037 rejected"           ($r.Status -eq 400) $r.Body
$r = Call POST "/api/appointments" (Variant @{ date = $friday.ToString("yyyy-MM-dd") }); Check "Friday rejected"          ($r.Status -eq 400) $r.Body
$r = Call POST "/api/appointments" (Variant @{ time = "09:00" });                    Check "Before opening time rejected" ($r.Status -eq 400) $r.Body
$r = Call POST "/api/appointments" (Variant @{ service = "Whitening (ref 29912311234567)" }); Check "Unknown service rejected" ($r.Status -eq 400) $r.Body
$r = Call POST "/api/appointments" (Variant @{ phone = "abc" });                     Check "Bad phone rejected"           ($r.Status -eq 400) $r.Body
$nc = $good.Clone(); $nc.Remove("consent")
$r = Call POST "/api/appointments" $nc;                                              Check "Booking without consent rejected" ($r.Status -eq 400) $r.Body
$r = Call POST "/api/appointments" $good
Check "Valid booking accepted" ($r.Status -eq 201) $r.Body
Check "Booking reply has no name or phone" (-not ($r.Body -match '"name"|"phone"')) $r.Body
$probe = Call POST "/api/appointments" (Variant @{ name = "Someone Else"; phone = "555-0199" })
Check "Known phone does not reveal its owner (Jane Doe)" (-not ($probe.Body -match "Jane")) $probe.Body

Write-Host "`n--- Small fixes (13, CORS) ---"
$r = Call GET "/api/patients/abc" $null $admin.S
Check "Bad patient id gives 404" ($r.Status -eq 404) $r.Status
$r = Call GET "/api/health" $null $null @{ Origin = "https://evil.example" }
Check "CORS refuses another website" (-not $r.Headers["Access-Control-Allow-Origin"]) $r.Headers["Access-Control-Allow-Origin"]

Write-Host "`n--- Rate limit (fix 7), runs last ---"
$codes = @()
1..6 | ForEach-Object { $codes += (Login "admin" "wrong-$_").R.Status }
Check "6th wrong login is blocked (429)" ($codes[-1] -eq 429) ($codes -join ",")

Write-Host "`nDone: $script:pass passed, $script:fail failed."
Write-Host "Your IP is now blocked from logging in for 15 minutes (that's the rate limit working)."
