<#
.SYNOPSIS
    vwcf - Interactive TUI and CLI to deploy and manage Vaultwarden on Cloudflare Workers.
.DESCRIPTION
    Zero-dependency Windows PowerShell (5.1 & 7+) tool. Deploys prebuilt vwcf release
    bundles directly through the Cloudflare REST API without Node.js, Rust, or Wrangler.

    Run interactively:
      irm https://raw.githubusercontent.com/vwcf/vwcf/main/scripts/deploy.ps1 | iex

    Or with CLI subcommands:
      .\deploy.ps1 deploy [--worker vwcf] [--r2] [--email] [--version v0.1.0] [--yes]
      .\deploy.ps1 update [--worker vwcf] [--yes]
      .\deploy.ps1 status
      .\deploy.ps1 config [list | set KEY=VAL | unset KEY | set-secret KEY | unset-secret KEY]
      .\deploy.ps1 bindings [r2 enable [bucket] | r2 disable | email enable | email disable]
      .\deploy.ps1 domain [list | add <host> | remove <host>]
      .\deploy.ps1 backup [--output vwcf.sql]
      .\deploy.ps1 remove [--delete-db] [--delete-r2] [--yes]
      .\deploy.ps1 logout
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$CliArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Enforce TLS 1.2+ on Windows PowerShell 5.1 (.NET Framework 4.8) without retaining legacy TLS 1.0/1.1/SSL3
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 12288 # Tls13
    } catch {}
} catch {}

Add-Type -AssemblyName System.Net.Http

# --- Globals & Config ---

$script:Repo = if ($env:VWCF_REPO) { $env:VWCF_REPO } else { 'vwcf/vwcf' }
$script:DefaultVersion = '' # Empty on main (latest); stamped to vX.Y.Z in GitHub Release assets
$script:CfApiBase = if ($env:VWCF_CF_API_BASE) { $env:VWCF_CF_API_BASE.TrimEnd('/') } else { 'https://api.cloudflare.com/client/v4' }
$script:GitHubApiBase = if ($env:VWCF_GITHUB_API_BASE) { $env:VWCF_GITHUB_API_BASE.TrimEnd('/') } else { 'https://api.github.com' }
$script:NoColor = -not [string]::IsNullOrEmpty($env:NO_COLOR)

$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:HttpHandler = New-Object System.Net.Http.HttpClientHandler
$script:HttpHandler.AllowAutoRedirect = $false
$script:Http = New-Object System.Net.Http.HttpClient($script:HttpHandler)
$script:Http.Timeout = [TimeSpan]::FromMinutes(5)
$script:Http.DefaultRequestHeaders.UserAgent.ParseAdd('vwcf-cli/1.0')

$script:State = @{
    Token          = $null
    AccountId      = $null
    AccountName    = $null
    WorkerName     = $null
    D1Name         = $null
    Yes            = $false
}

function Get-Prop {
    param([object]$Obj, [string]$Name)
    if ($null -ne $Obj -and $Obj.PSObject.Properties[$Name]) { return $Obj.$Name }
    return $null
}

function Get-D1BindingId {
    param([object]$Binding)
    $v = Get-Prop $Binding 'id'
    if ($v) { return $v }
    return Get-Prop $Binding 'database_id'
}

function Test-IsWindowsPlatform {
    if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
    return [bool]$IsWindows
}

function Get-ConfigPath {
    $base = if ($env:APPDATA) { $env:APPDATA } elseif ($HOME) { Join-Path $HOME '.config' } else { throw 'Neither APPDATA nor HOME is set; cannot determine config directory safely.' }
    return Join-Path (Join-Path $base 'vwcf') 'config.json'
}

function Read-SavedConfig {
    $path = Get-ConfigPath
    if (-not (Test-Path -LiteralPath $path)) { return @{} }
    try {
        $raw = [IO.File]::ReadAllText($path, $script:Utf8NoBom)
        $obj = $raw | ConvertFrom-Json
        $map = @{}
        foreach ($prop in $obj.PSObject.Properties) { $map[$prop.Name] = $prop.Value }
        return $map
    } catch {
        return @{}
    }
}

function Save-Config {
    param([bool]$IncludeToken = $false)
    $path = Get-ConfigPath
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { [IO.Directory]::CreateDirectory($dir) | Out-Null }
    $data = [ordered]@{
        account_id   = $script:State.AccountId
        account_name = $script:State.AccountName
        worker_name  = $script:State.WorkerName
    }
    if ($script:State.D1Name) { $data['d1_name'] = $script:State.D1Name }
    if ($IncludeToken -and $script:State.Token) {
        if (Test-IsWindowsPlatform) {
            $sec = ConvertTo-SecureString $script:State.Token -AsPlainText -Force
            $data['token_dpapi'] = ConvertFrom-SecureString $sec
        } else {
            Write-Warn 'DPAPI token encryption is only available on Windows; API token was not saved.'
        }
    } else {
        $existing = Read-SavedConfig
        if ($existing.ContainsKey('token_dpapi') -and $existing['token_dpapi']) {
            $data['token_dpapi'] = $existing['token_dpapi']
        }
    }
    [IO.File]::WriteAllText($path, ($data | ConvertTo-Json -Depth 5), $script:Utf8NoBom)
}

function Clear-SavedConfig {
    $path = Get-ConfigPath
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}

# --- Console UI Helpers ---

function Write-Color {
    param([string]$Text, [string]$Color = 'White', [switch]$NoNewline)
    if ($script:NoColor) {
        if ($NoNewline) { Write-Host $Text -NoNewline } else { Write-Host $Text }
    } else {
        if ($NoNewline) { Write-Host $Text -ForegroundColor $Color -NoNewline } else { Write-Host $Text -ForegroundColor $Color }
    }
}

function Write-Info  { param([string]$Msg) Write-Color "  -> $Msg" 'Cyan' }
function Write-Ok    { param([string]$Msg) Write-Color "  [ok] $Msg" 'Green' }
function Write-Warn  { param([string]$Msg) Write-Color "  [!] $Msg" 'Yellow' }
function Write-Err   { param([string]$Msg) Write-Color "  [error] $Msg" 'Red' }

function Read-Prompt {
    param([string]$Label, [string]$Default = '')
    if ($Default) {
        $ans = Read-Host "$Label [$Default]"
        if ($null -eq $ans -or [string]::IsNullOrWhiteSpace($ans)) { return $Default }
        return $ans.Trim()
    }
    $ans = Read-Host $Label
    if ($null -eq $ans) { return '' }
    return $ans.Trim()
}

function Assert-ValidWorkerName {
    param([string]$Name)
    if ($Name -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') {
        throw "Invalid Worker name '$Name'. Use 1-63 lowercase letters, digits, hyphens, or underscores."
    }
}

function Assert-ValidAccountId {
    param([string]$Id)
    if ($Id -notmatch '^[a-zA-Z0-9_-]{1,64}$') {
        throw "Invalid Cloudflare Account ID '$Id'."
    }
}

function Assert-ValidVersion {
    param([string]$Version)
    if (-not $Version -or $Version.ToLowerInvariant() -eq 'latest') { return }
    if ($Version.Length -gt 64 -or $Version.Contains('..') -or $Version -notmatch '^[0-9A-Za-z._-]+$') {
        throw "Invalid release version '$Version'."
    }
}

function Assert-SafeUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url) -or $Url -match '[\r\n]') {
        throw "Refusing invalid URL: $Url"
    }
    if ($Url -match '^https://' -or $Url -match '^http://(127\.0\.0\.1|localhost)(:|/|$)') {
        return
    }
    throw "Refusing insecure URL (HTTPS required): $Url"
}

function Assert-ValidBundleModuleName {
    param([string]$Name, [string]$Field)
    if (-not $Name -or $Name.Contains('..') -or $Name -notmatch '^[0-9A-Za-z._-]+$') {
        throw "Invalid bundle $Field filename '$Name'."
    }
}

function Test-IsWorkersDevHost {
    param([string]$Hostname)
    if (-not $Hostname) { return $false }
    $h = $Hostname.Trim().ToLowerInvariant()
    return ($h -eq 'workers.dev' -or $h.EndsWith('.workers.dev'))
}

function Test-HasNonWorkersDevDomain {
    param([object[]]$Domains)
    foreach ($d in @($Domains)) {
        if ($null -eq $d) { continue }
        $h = Get-Prop $d 'hostname'
        if ($h -and -not (Test-IsWorkersDevHost $h)) { return $true }
    }
    return $false
}

function Read-SecretPrompt {
    param([string]$Label)
    $sec = Read-Host $Label -AsSecureString
    if ($null -eq $sec) { return '' }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        if ($null -eq $plain) { return '' }
        return $plain
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Read-Confirm {
    param([string]$Label, [bool]$DefaultYes = $false)
    if ($script:State.Yes) { return $true }
    $hint = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    $raw = Read-Host "$Label $hint"
    $ans = if ($null -eq $raw) { '' } else { $raw.Trim().ToLowerInvariant() }
    if (-not $ans) { return $DefaultYes }
    return ($ans -eq 'y' -or $ans -eq 'yes')
}

function Pause-Tui {
    Write-Host ''
    Read-Host 'Press Enter to continue' | Out-Null
}

# --- Pure .NET RSA-2048 PKCS#1 PEM Generator (works in PS 5.1 & PS 7, no OpenSSL) ---

function Encode-DerLength {
    param([int]$Length)
    if ($Length -lt 128) { return ,([byte[]]@([byte]$Length)) }
    if ($Length -lt 256) { return ,([byte[]]@(0x81, [byte]$Length)) }
    if ($Length -lt 65536) { return ,([byte[]]@(0x82, [byte](($Length -shr 8) -band 0xff), [byte]($Length -band 0xff))) }
    throw "DER length too large: $Length"
}

function Encode-DerInteger {
    param([byte[]]$Value)
    $idx = 0
    while ($idx -lt ($Value.Length - 1) -and $Value[$idx] -eq 0) { $idx++ }
    $len = $Value.Length - $idx
    $needPad = ($Value[$idx] -band 0x80) -ne 0
    $bodyLen = $len + $(if ($needPad) { 1 } else { 0 })
    $lenBytes = Encode-DerLength $bodyLen
    $out = New-Object byte[] (1 + $lenBytes.Length + $bodyLen)
    $out[0] = 0x02
    [Array]::Copy($lenBytes, 0, $out, 1, $lenBytes.Length)
    $pos = 1 + $lenBytes.Length
    if ($needPad) { $out[$pos++] = 0x00 }
    [Array]::Copy($Value, $idx, $out, $pos, $len)
    return ,$out
}

function New-RsaPrivateKeyPem {
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(2048)
    try {
        $p = $rsa.ExportParameters($true)
        $parts = @(
            (Encode-DerInteger ([byte[]]@(0x00))),
            (Encode-DerInteger $p.Modulus),
            (Encode-DerInteger $p.Exponent),
            (Encode-DerInteger $p.D),
            (Encode-DerInteger $p.P),
            (Encode-DerInteger $p.Q),
            (Encode-DerInteger $p.DP),
            (Encode-DerInteger $p.DQ),
            (Encode-DerInteger $p.InverseQ)
        )
        $total = 0
        foreach ($part in $parts) { $total += $part.Length }
        $lenBytes = Encode-DerLength $total
        $der = New-Object byte[] (1 + $lenBytes.Length + $total)
        $der[0] = 0x30
        [Array]::Copy($lenBytes, 0, $der, 1, $lenBytes.Length)
        $pos = 1 + $lenBytes.Length
        foreach ($part in $parts) {
            [Array]::Copy($part, 0, $der, $pos, $part.Length)
            $pos += $part.Length
        }
        $b64 = [Convert]::ToBase64String($der)
        $pemType = 'RSA PRIVATE KEY'
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append("-----BEGIN $pemType-----`n")
        for ($i = 0; $i -lt $b64.Length; $i += 64) {
            $chunk = [Math]::Min(64, $b64.Length - $i)
            [void]$sb.Append($b64.Substring($i, $chunk))
            [void]$sb.Append("`n")
        }
        [void]$sb.Append("-----END $pemType-----`n")
        return $sb.ToString()
    } finally {
        $rsa.Dispose()
    }
}

function New-RandomToken {
    param([int]$Bytes = 48)
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($buf)
}

function Get-FileSha256 {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($Path)
    try {
        $hash = $sha.ComputeHash($fs)
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

# --- Cloudflare REST API Client ---

function Add-MultipartPart {
    param(
        [System.Net.Http.MultipartFormDataContent]$Form,
        [System.Net.Http.HttpContent]$Part,
        [string]$Name,
        [string]$FileName = $null
    )
    $cd = New-Object System.Net.Http.Headers.ContentDispositionHeaderValue('form-data')
    $cd.Name = "`"$Name`""
    if ($FileName) { $cd.FileName = "`"$FileName`"" }
    $Part.Headers.ContentDisposition = $cd
    $Form.Add($Part)
}

function Send-SafeHttpRequest {
    param(
        [string]$Method,
        [string]$Url,
        [string]$BearerToken = $null,
        [System.Net.Http.HttpContent]$Content = $null
    )
    $currentUrl = $Url
    $currentMethod = $Method
    $currentToken = $BearerToken
    $currentContent = $Content
    for ($hop = 0; $hop -lt 10; $hop++) {
        Assert-SafeUrl -Url $currentUrl
        $req = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($currentMethod)), $currentUrl)
        if ($currentToken) {
            $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Bearer', $currentToken)
        }
        if ($null -ne $currentContent) { $req.Content = $currentContent }
        $resp = $null
        try {
            $resp = $script:Http.SendAsync($req).GetAwaiter().GetResult()
        } finally {
            $req.Dispose()
        }
        $code = [int]$resp.StatusCode
        if ($code -in @(301, 302, 303, 307, 308) -and $resp.Headers.Location) {
            $baseUri = New-Object System.Uri($currentUrl)
            $nextUri = New-Object System.Uri($baseUri, $resp.Headers.Location)
            $nextUrl = $nextUri.AbsoluteUri
            $resp.Dispose()
            Assert-SafeUrl -Url $nextUrl
            if ($baseUri.Scheme -eq 'https' -and $nextUri.Scheme -ne 'https') {
                throw "Refusing HTTPS downgrade redirect to $nextUrl"
            }
            if ($nextUri.Authority -ne $baseUri.Authority) {
                $currentToken = $null
            }
            if ($code -in @(301, 302, 303) -and $currentMethod -notin @('GET', 'HEAD')) {
                $currentMethod = 'GET'
                $currentContent = $null
            }
            $currentUrl = $nextUrl
            continue
        }
        return $resp
    }
    throw "Too many HTTP redirects fetching $Url"
}

function Invoke-HttpRaw {
    param(
        [string]$Method,
        [string]$Url,
        [string]$BearerToken = $null,
        [System.Net.Http.HttpContent]$Content = $null
    )
    $resp = Send-SafeHttpRequest -Method $Method -Url $Url -BearerToken $BearerToken -Content $Content
    try {
        $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $retryAfter = $null
        if ($resp.Headers.RetryAfter -and $resp.Headers.RetryAfter.Delta) {
            $retryAfter = [int][Math]::Ceiling($resp.Headers.RetryAfter.Delta.TotalSeconds)
        }
        return @{
            Status     = [int]$resp.StatusCode
            Body       = $body
            RetryAfter = $retryAfter
        }
    } finally {
        $resp.Dispose()
    }
}

function Invoke-CfApi {
    param(
        [string]$Method,
        [string]$Path,
        [object]$Body = $null,
        [System.Net.Http.HttpContent]$RawContent = $null,
        [string]$BearerToken = $null,
        [switch]$AllowNotFound
    )
    $token = if ($BearerToken) { $BearerToken } else { $script:State.Token }
    $url = if ($Path.StartsWith('http')) { $Path } else { "$($script:CfApiBase)$Path" }

    $content = $RawContent
    if ($null -eq $content -and $null -ne $Body) {
        $json = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 20 -Compress }
        $content = New-Object System.Net.Http.StringContent($json, $script:Utf8NoBom, 'application/json')
    }

    $res = Invoke-HttpRaw -Method $Method -Url $url -BearerToken $token -Content $content
    if ($AllowNotFound -and $res.Status -eq 404) { return $null }

    $parsed = $null
    try {
        if ($res.Body) { $parsed = $res.Body | ConvertFrom-Json }
    } catch {}

    if ($AllowNotFound -and $parsed -and $parsed.errors) {
        foreach ($e in $parsed.errors) {
            if ($e.code -in @(10007, 10006, 7404, 10002)) { return $null }
        }
    }

    if ($res.Status -lt 200 -or $res.Status -ge 300 -or ($parsed -and $parsed.PSObject.Properties['success'] -and -not $parsed.success)) {
        $detail = $res.Body
        if ($parsed -and $parsed.PSObject.Properties['errors'] -and @($parsed.errors).Count -gt 0) {
            $msgs = @($parsed.errors | ForEach-Object { "[$($_.code)] $($_.message)" })
            $detail = $msgs -join '; '
        }
        throw "Cloudflare API $Method $Path failed (HTTP $($res.Status)): $detail"
    }

    if ($parsed -and $parsed.PSObject.Properties['result']) {
        return $parsed.result
    }
    return $parsed
}

function Get-FileDownload {
    param([string]$Url, [string]$DestPath)
    $resp = Send-SafeHttpRequest -Method GET -Url $Url
    try {
        if (-not $resp.IsSuccessStatusCode) {
            throw "Download failed (HTTP $([int]$resp.StatusCode)): $Url"
        }
        $bytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        [IO.File]::WriteAllBytes($DestPath, $bytes)
    } finally {
        $resp.Dispose()
    }
}

function Decode-JwtPayload {
    param([string]$Jwt)
    try {
        $parts = $Jwt.Split('.')
        if ($parts.Length -lt 2) { return $null }
        $b64 = $parts[1].Replace('-', '+').Replace('_', '/')
        switch ($b64.Length % 4) {
            2 { $b64 += '==' }
            3 { $b64 += '=' }
        }
        $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
        return $json | ConvertFrom-Json
    } catch {
        return $null
    }
}

# --- Auth & Account Resolution ---

function Ensure-Auth {
    param([switch]$ForcePrompt)
    $saved = Read-SavedConfig

    if (-not $ForcePrompt) {
        if (-not $script:State.WorkerName -and $env:VWCF_WORKER_NAME) { $script:State.WorkerName = $env:VWCF_WORKER_NAME.Trim() }
        if (-not $script:State.WorkerName -and $saved['worker_name']) { $script:State.WorkerName = $saved['worker_name'] }
        if (-not $script:State.WorkerName) { $script:State.WorkerName = 'vwcf' }
        if (-not $script:State.D1Name -and $saved['d1_name']) { $script:State.D1Name = $saved['d1_name'] }
        if (-not $script:State.AccountId -and $env:CLOUDFLARE_ACCOUNT_ID) { $script:State.AccountId = $env:CLOUDFLARE_ACCOUNT_ID.Trim() }

        $tokenOverridden = [bool]$script:State.Token
        if (-not $script:State.Token -and $env:CLOUDFLARE_API_TOKEN) {
            $script:State.Token = $env:CLOUDFLARE_API_TOKEN.Trim()
            $tokenOverridden = $true
        }
        $savedToken = $null
        if ($saved['token_dpapi'] -and (Test-IsWindowsPlatform)) {
            try {
                $sec = ConvertTo-SecureString $saved['token_dpapi']
                $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
                try { $savedToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
                finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            } catch {}
        }
        if (-not $script:State.Token -and $savedToken) {
            $script:State.Token = $savedToken
        }
        # Only reuse saved account_id when using the saved token (or when no token was saved)
        if (-not $script:State.AccountId -and $saved['account_id'] -and (-not $tokenOverridden -or -not $savedToken -or $script:State.Token -eq $savedToken)) {
            $script:State.AccountId = $saved['account_id']
            $script:State.AccountName = $saved['account_name']
        }
    }

    if (-not $script:State.WorkerName) { $script:State.WorkerName = 'vwcf' }
    $promptedToken = $false
    if (-not $script:State.Token) {
        if ($script:State.Yes) {
            throw 'CLOUDFLARE_API_TOKEN is required in non-interactive mode.'
        }
        Write-Host ''
        Write-Color '  Cloudflare API Token setup' 'Cyan'
        Write-Host '  Create a Custom Token at: https://dash.cloudflare.com/profile/api-tokens'
        Write-Host '  Required permissions:'
        Write-Host '    - Account -> Workers Scripts -> Edit'
        Write-Host '    - Account -> D1 -> Edit'
        Write-Host '    - Account -> Account Settings -> Read'
        Write-Host '  Optional permissions (only if using those features):'
        Write-Host '    - Account -> Workers R2 Storage -> Edit   (attachments / file Sends)'
        Write-Host '    - Zone -> Workers Routes -> Edit + Zone -> Read   (custom domains)'
        Write-Host ''
        $script:State.Token = (Read-SecretPrompt 'Enter Cloudflare API Token').Trim()
        if (-not $script:State.Token) { throw 'No API token provided.' }
        $promptedToken = $true
    }

    Assert-ValidWorkerName $script:State.WorkerName

    # Verify token
    $verify = $null
    $verifyErr = $null
    try {
        $verify = Invoke-CfApi -Method GET -Path '/user/tokens/verify'
    } catch {
        $verifyErr = $_
    }
    if ($null -ne $verify) {
        $vstatus = Get-Prop $verify 'status'
        if ($vstatus -and $vstatus -ne 'active') {
            $script:State.Token = $null
            throw "API token status is '$vstatus', expected 'active'."
        }
    } elseif ($null -ne $verifyErr) {
        if ($verifyErr.Exception.Message -match 'HTTP 401\b') {
            $script:State.Token = $null
            throw "Cloudflare API token verification failed: $verifyErr"
        }
        # Some scoped tokens may not allow /user/tokens/verify; test /accounts before failing
        if (-not $script:State.AccountId) {
            try {
                $null = Invoke-CfApi -Method GET -Path '/accounts?per_page=5'
            } catch {
                $script:State.Token = $null
                throw "Cloudflare API token verification failed: $verifyErr"
            }
        }
    }

    # Resolve Account ID
    if (-not $script:State.AccountId) {
        $accounts = @()
        try {
            $res = Invoke-CfApi -Method GET -Path '/accounts?per_page=50'
            if ($res) { $accounts = @($res) }
        } catch {}

        if ($accounts.Count -eq 1) {
            $script:State.AccountId = $accounts[0].id
            $script:State.AccountName = $accounts[0].name
            Write-Ok "Account: $($script:State.AccountName) ($($script:State.AccountId))"
        } elseif ($accounts.Count -gt 1) {
            if ($script:State.Yes) {
                throw 'Multiple Cloudflare accounts found. Set CLOUDFLARE_ACCOUNT_ID or pass --account.'
            }
            Write-Host ''
            Write-Color '  Select a Cloudflare account:' 'Cyan'
            for ($i = 0; $i -lt $accounts.Count; $i++) {
                Write-Host "    $($i + 1)) $($accounts[$i].name) ($($accounts[$i].id))"
            }
            $pickRaw = Read-Prompt 'Account number' '1'
            $pick = 0
            if (-not [int]::TryParse($pickRaw, [ref]$pick) -or $pick -lt 1 -or $pick -gt $accounts.Count) {
                throw "Invalid selection: '$pickRaw'."
            }
            $script:State.AccountId = $accounts[$pick - 1].id
            $script:State.AccountName = $accounts[$pick - 1].name
        } else {
            if ($script:State.Yes) {
                throw 'Could not auto-detect Account ID. Set CLOUDFLARE_ACCOUNT_ID or pass --account.'
            }
            Write-Warn 'Could not list accounts automatically (token may lack Account Settings:Read).'
            $script:State.AccountId = Read-Prompt 'Enter Cloudflare Account ID'
            if (-not $script:State.AccountId) { throw 'Account ID is required.' }
        }
    }

    Assert-ValidAccountId $script:State.AccountId

    if ($promptedToken -and -not $script:State.Yes) {
        $saveToken = Read-Confirm 'Save API token locally (encrypted for your Windows user via DPAPI)?' $false
        Save-Config -IncludeToken $saveToken
    }
}

# --- Cloudflare Resource Helpers ---

function Get-WorkerSettings {
    param([string]$WorkerName = $script:State.WorkerName)
    return Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/settings" -AllowNotFound
}

function Get-WorkerService {
    param([string]$WorkerName = $script:State.WorkerName)
    return Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/services/$WorkerName" -AllowNotFound
}

function Get-WorkerSecrets {
    param([string]$WorkerName = $script:State.WorkerName)
    $res = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/secrets" -AllowNotFound
    if (-not $res) { return ,(@()) }
    return ,(@($res))
}

function Get-AccountSubdomain {
    $res = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/subdomain" -AllowNotFound
    return Get-Prop $res 'subdomain'
}

function Set-WorkerSubdomainEnabled {
    param(
        [string]$WorkerName = $script:State.WorkerName,
        [bool]$Enabled,
        [bool]$Force = $false
    )
    $subStatus = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/subdomain" -AllowNotFound
    $subRaw = Get-Prop $subStatus 'enabled'
    $subKnown = ($null -ne $subRaw)
    $subEnabled = [bool]$subRaw
    if (-not $subKnown -or $Force -or ($subEnabled -ne $Enabled)) {
        $null = Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/subdomain" -Body @{ enabled = $Enabled }
        return $true
    }
    return $false
}

function Get-WorkerDomains {
    param([string]$WorkerName = $script:State.WorkerName)
    $res = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/domains?service=$([Uri]::EscapeDataString($WorkerName))" -AllowNotFound
    if (-not $res) { return ,(@()) }
    return ,(@($res))
}

function Find-D1Database {
    param([string]$DbName)
    $res = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/d1/database?name=$([Uri]::EscapeDataString($DbName))" -AllowNotFound
    if (-not $res) { return $null }
    foreach ($db in @($res)) {
        if ($db.name -eq $DbName) { return $db }
    }
    return $null
}

function Ensure-D1Database {
    param([string]$DbName)
    $existing = Find-D1Database -DbName $DbName
    if ($existing) {
        Write-Ok "Using existing D1 database '$DbName' ($($existing.uuid))"
        return $existing.uuid
    }
    Write-Info "Creating D1 database '$DbName'..."
    try {
        $created = Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/d1/database" -Body @{ name = $DbName }
        Write-Ok "Created D1 database '$DbName' ($($created.uuid))"
        return $created.uuid
    } catch {
        # Handle concurrent first-deploy race where another deploy created the database first
        $retry = Find-D1Database -DbName $DbName
        if ($retry) {
            Write-Ok "Using existing D1 database '$DbName' ($($retry.uuid))"
            return $retry.uuid
        }
        throw
    }
}

function Invoke-D1Query {
    param([string]$DbId, [string]$Sql)
    return Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/d1/database/$DbId/query" -Body @{ sql = $Sql }
}

function Ensure-R2Bucket {
    param([string]$BucketName)
    $existing = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/r2/buckets/$([Uri]::EscapeDataString($BucketName))" -AllowNotFound
    if ($existing) {
        Write-Ok "Using existing R2 bucket '$BucketName'"
        return
    }
    Write-Info "Creating R2 bucket '$BucketName'..."
    $null = Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/r2/buckets" -Body @{ name = $BucketName }
    Write-Ok "Created R2 bucket '$BucketName'"
}

function Patch-WorkerBindings {
    param(
        [string]$WorkerName,
        [hashtable]$SetVars = @{},
        [string[]]$UnsetVars = @(),
        [string]$SetR2Bucket = $null,
        [switch]$RemoveR2,
        [switch]$AddEmail,
        [switch]$RemoveEmail
    )
    $settings = Get-WorkerSettings -WorkerName $WorkerName
    if (-not $settings) { throw "Worker '$WorkerName' is not deployed yet." }

    $bindings = New-Object 'System.Collections.Generic.List[object]'
    $plainMap = [ordered]@{}
    $hasR2 = $false
    $hasEmail = $false

    foreach ($b in @($settings.bindings)) {
        if ($b.type -eq 'plain_text') {
            $plainMap[$b.name] = $b.text
        } elseif ($b.type -eq 'r2_bucket' -and $b.name -eq 'STORAGE') {
            if ($RemoveR2) { continue }
            if ($SetR2Bucket) {
                $bindings.Add(@{ type = 'r2_bucket'; name = 'STORAGE'; bucket_name = $SetR2Bucket })
            } else {
                $bindings.Add(@{ type = 'inherit'; name = $b.name })
            }
            $hasR2 = $true
        } elseif ($b.type -eq 'send_email' -and $b.name -eq 'EMAIL') {
            if ($RemoveEmail) { continue }
            $bindings.Add(@{ type = 'inherit'; name = $b.name })
            $hasEmail = $true
        } else {
            $bindings.Add(@{ type = 'inherit'; name = $b.name })
        }
    }

    if ($SetR2Bucket -and -not $hasR2) {
        $bindings.Add(@{ type = 'r2_bucket'; name = 'STORAGE'; bucket_name = $SetR2Bucket })
    }
    if ($AddEmail -and -not $hasEmail) {
        $bindings.Add(@{ type = 'send_email'; name = 'EMAIL' })
    }

    foreach ($k in $UnsetVars) {
        if ($plainMap.Contains($k)) { $plainMap.Remove($k) }
    }
    foreach ($k in $SetVars.Keys) {
        $plainMap[$k] = [string]$SetVars[$k]
    }
    foreach ($k in $plainMap.Keys) {
        $bindings.Add(@{ type = 'plain_text'; name = $k; text = $plainMap[$k] })
    }

    $payloadJson = (@{ bindings = $bindings } | ConvertTo-Json -Depth 20 -Compress)
    $form = New-Object System.Net.Http.MultipartFormDataContent
    $part = New-Object System.Net.Http.StringContent($payloadJson, $script:Utf8NoBom, 'application/json')
    Add-MultipartPart -Form $form -Part $part -Name 'settings' -FileName 'settings.json'
    try {
        $null = Invoke-CfApi -Method PATCH -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/settings" -RawContent $form
    } finally {
        $form.Dispose()
    }
}

function Set-WorkerSecret {
    param([string]$WorkerName, [string]$Name, [string]$Value)
    $null = Invoke-CfApi -Method PUT -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/secrets" -Body @{
        name = $Name
        text = $Value
        type = 'secret_text'
    }
}

function Remove-WorkerSecret {
    param([string]$WorkerName, [string]$Name)
    $null = Invoke-CfApi -Method DELETE -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/secrets/$([Uri]::EscapeDataString($Name))"
}

# --- Bundle Download & Verification ---

function Resolve-ReleaseBundle {
    param([string]$Version = '', [string]$LocalBundle = '', [string]$TempDir)

    if ($LocalBundle) {
        if (-not (Test-Path -LiteralPath $LocalBundle)) { throw "Bundle file not found: $LocalBundle" }
        Write-Info "Using local bundle: $LocalBundle"
        return (Resolve-Path -LiteralPath $LocalBundle).Path
    }

    Assert-ValidVersion -Version $Version
    $releaseUrl = if ($Version -and $Version.ToLowerInvariant() -ne 'latest') {
        $tag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
        "$($script:GitHubApiBase)/repos/$($script:Repo)/releases/tags/$tag"
    } else {
        "$($script:GitHubApiBase)/repos/$($script:Repo)/releases/latest"
    }

    Write-Info "Checking GitHub release ($releaseUrl)..."
    $res = Invoke-HttpRaw -Method GET -Url $releaseUrl
    if ($res.Status -lt 200 -or $res.Status -ge 300) {
        throw "Could not fetch release info from GitHub (HTTP $($res.Status)). Has a release been published on $($script:Repo) yet?"
    }
    $release = $res.Body | ConvertFrom-Json
    $tagName = $release.tag_name
    $archiveAsset = $null
    $shaAsset = $null
    foreach ($asset in @($release.assets)) {
        if ($asset.name -match '^vwcf-v[0-9A-Za-z._-]+\.tar\.gz$' -and -not $asset.name.Contains('..')) { $archiveAsset = $asset }
        elseif ($asset.name -match '^vwcf-v[0-9A-Za-z._-]+\.tar\.gz\.sha256$' -and -not $asset.name.Contains('..')) { $shaAsset = $asset }
    }
    if (-not $archiveAsset) {
        throw "Release $tagName does not contain a prebuilt vwcf bundle (.tar.gz)."
    }

    $archivePath = Join-Path $TempDir $archiveAsset.name
    Write-Info "Downloading $($archiveAsset.name) ($tagName)..."
    Get-FileDownload -Url $archiveAsset.browser_download_url -DestPath $archivePath

    if (-not $shaAsset) {
        throw "Release $tagName is missing its .sha256 checksum asset; refusing to deploy an unverified archive."
    }
    $shaPath = Join-Path $TempDir $shaAsset.name
    Get-FileDownload -Url $shaAsset.browser_download_url -DestPath $shaPath
    $expected = ([IO.File]::ReadAllText($shaPath, $script:Utf8NoBom).Trim().Split(' ', [StringSplitOptions]::RemoveEmptyEntries))[0].ToLowerInvariant()
    $actual = Get-FileSha256 -Path $archivePath
    if ($actual -ne $expected) {
        throw "SHA-256 verification failed for $($archiveAsset.name)! Expected $expected, got $actual."
    }
    Write-Ok "Verified SHA-256 ($($actual.Substring(0, 12))...)"
    return $archivePath
}

function Extract-Bundle {
    param([string]$ArchivePath, [string]$DestDir)
    $tar = Get-Command 'tar' -ErrorAction SilentlyContinue
    if (-not $tar) {
        throw 'tar.exe was not found. Windows 10 (1803+) or Windows 11 is required.'
    }
    $tvOut = & $tar.Source -tvzf $ArchivePath
    if ($LASTEXITCODE -ne 0) { throw "Failed to inspect bundle archive (tar exit code $LASTEXITCODE)." }
    foreach ($line in @($tvOut)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $typeChar = $line[0]
        if ($typeChar -ne '-' -and $typeChar -ne 'd') {
            throw "Refusing bundle archive with unsupported entry type ($typeChar): $line"
        }
    }
    $tzOut = & $tar.Source -tzf $ArchivePath
    if ($LASTEXITCODE -ne 0) { throw "Failed to list bundle archive (tar exit code $LASTEXITCODE)." }
    foreach ($entry in @($tzOut)) {
        $cleanEntry = $entry.TrimEnd("`r")
        if (-not $cleanEntry) { continue }
        if ($cleanEntry.StartsWith('/') -or $cleanEntry.Contains('\') -or $cleanEntry -match '^[A-Za-z]:') {
            throw "Refusing bundle archive with unsafe path: $cleanEntry"
        }
        $norm = $cleanEntry -replace '^\./', ''
        if (($norm.Split('/')) -contains '..') {
            throw "Refusing bundle archive with path traversal entry: $cleanEntry"
        }
        if ($norm -ne 'vwcf' -and -not $norm.StartsWith('vwcf/')) {
            throw "Refusing bundle archive entry outside vwcf/: $cleanEntry"
        }
    }
    & $tar.Source -xzf $ArchivePath -C $DestDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to extract bundle (tar exit code $LASTEXITCODE)." }
    $pkgDir = Join-Path $DestDir 'vwcf'
    if (-not (Test-Path -LiteralPath (Join-Path $pkgDir 'bundle.json'))) {
        throw 'Invalid bundle archive: missing vwcf/bundle.json.'
    }
    return $pkgDir
}

# --- D1 Migrations (Wrangler-compatible d1_migrations table) ---

function Apply-D1Migrations {
    param([string]$DbId, [string]$BundleDir)
    $migListPath = Join-Path $BundleDir 'migrations-list.txt'
    $migFiles = @([IO.File]::ReadAllLines($migListPath, $script:Utf8NoBom) | Where-Object { $_.Trim() -ne '' })
    foreach ($mf in $migFiles) {
        if ($mf.Contains('..') -or $mf -notmatch '^[0-9A-Za-z._-]+\.sql$') {
            throw "Invalid migration filename '$mf' in bundle."
        }
    }

    $createSql = 'CREATE TABLE IF NOT EXISTS "d1_migrations"(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL);'
    $null = Invoke-D1Query -DbId $DbId -Sql $createSql

    $listRes = Invoke-D1Query -DbId $DbId -Sql 'SELECT name FROM "d1_migrations" ORDER BY id;'
    $applied = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($listRes) {
        foreach ($stmt in @($listRes)) {
            if ($stmt.results) {
                foreach ($row in @($stmt.results)) { [void]$applied.Add([string]$row.name) }
            }
        }
    }

    $pending = @($migFiles | Where-Object { -not $applied.Contains($_) })
    if ($pending.Count -eq 0) {
        Write-Ok "D1 schema is up to date ($($applied.Count) migrations applied)"
    } else {
        Write-Info "Applying $($pending.Count) D1 migration(s)..."
        $i = 0
        foreach ($name in $pending) {
            $i++
            $sqlPath = Join-Path (Join-Path $BundleDir 'migrations') $name
            $sql = [IO.File]::ReadAllText($sqlPath, $script:Utf8NoBom)
            $escaped = $name.Replace("'", "''")
            $fullSql = "$sql`nINSERT INTO `"d1_migrations`" (name) VALUES ('$escaped');"
            $null = Invoke-D1Query -DbId $DbId -Sql $fullSql
            if ($i -eq $pending.Count -or ($i % 10 -eq 0)) {
                Write-Host "    Applied $i/$($pending.Count): $name"
            }
        }
        Write-Ok "Applied $($pending.Count) migration(s)"
    }

    $indexesPath = Join-Path $BundleDir 'd1-indexes.sql'
    if (Test-Path -LiteralPath $indexesPath) {
        $idxSql = [IO.File]::ReadAllText($indexesPath, $script:Utf8NoBom)
        if ($idxSql.Trim() -ne '') {
            $null = Invoke-D1Query -DbId $DbId -Sql $idxSql
            Write-Ok 'Ensured D1 secondary indexes'
        }
    }
}

# --- Workers Static Assets Upload ---

function Upload-StaticAssets {
    param([string]$WorkerName, [string]$BundleDir)
    $manifestJson = [IO.File]::ReadAllText((Join-Path $BundleDir 'assets-manifest.json'), $script:Utf8NoBom)

    # Index hash -> { Path, ContentType } from assets-meta.tsv
    $hashMap = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $BundleDir 'assets-meta.tsv'), $script:Utf8NoBom)) {
        if (-not $line.Trim()) { continue }
        $cols = $line.Split("`t")
        if ($cols.Length -ge 4) {
            $h = $cols[0]
            $rp = $cols[1]
            $ct = $cols[3]
            if ($h -notmatch '^[0-9a-f]{32}$') { throw "Invalid asset hash '$h' in bundle metadata." }
            if (-not $rp -or $rp.StartsWith('/') -or $rp.Contains('\') -or $rp -match '^[A-Za-z]:' -or $rp -match '[\r\n]' -or (($rp.Split('/')) -contains '..')) {
                throw "Invalid asset path '$rp' in bundle metadata."
            }
            if ($ct -match '[\r\n]') { throw "Invalid asset Content-Type '$ct' in bundle metadata." }
            $hashMap[$h] = @{ RelPath = $rp; Size = [long]$cols[2]; ContentType = $ct }
        }
    }

    Write-Info 'Starting static asset upload session...'
    $session = Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/workers/scripts/$WorkerName/assets-upload-session" -Body $manifestJson
    $uploadJwt = Get-Prop $session 'jwt'
    $buckets = New-Object 'System.Collections.Generic.List[object]'
    $rawBuckets = Get-Prop $session 'buckets'
    if ($rawBuckets) {
        foreach ($b in @($rawBuckets)) {
            $items = @($b)
            if ($items.Count -gt 0) { $buckets.Add($items) }
        }
    }

    $totalFiles = 0
    foreach ($b in $buckets) { $totalFiles += $b.Count }

    if ($totalFiles -eq 0) {
        Write-Ok 'All static assets already cached on Cloudflare'
        return $uploadJwt
    }

    $payload = Decode-JwtPayload -Jwt $uploadJwt
    $singleMode = ($payload -and $payload.PSObject.Properties['wrangler_single_asset_uploads'] -and $payload.wrangler_single_asset_uploads -eq $true)
    $webVaultDir = Join-Path $BundleDir 'web-vault'
    $completionJwt = $uploadJwt

    if ($singleMode) {
        Write-Info "Uploading $totalFiles static asset(s) (single-file mode)..."
        $done = 0
        foreach ($bucket in $buckets) {
            foreach ($hash in @($bucket)) {
                $entry = $hashMap[$hash]
                if (-not $entry) { throw "Asset hash $hash missing from bundle metadata." }
                $absPath = Join-Path $webVaultDir ($entry.RelPath.Replace('/', [IO.Path]::DirectorySeparatorChar))
                $bytes = [IO.File]::ReadAllBytes($absPath)
                $res = Invoke-AssetUploadWithRetry -ScriptBlock {
                    $content = New-Object System.Net.Http.ByteArrayContent(,$bytes)
                    $content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse($entry.ContentType)
                    try {
                        return Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/workers/assets/upload/$hash" -RawContent $content -BearerToken $uploadJwt
                    } finally {
                        $content.Dispose()
                    }
                }
                $newJwt = Get-Prop $res 'jwt'
                if ($newJwt) { $completionJwt = $newJwt }
                $done++
                if ($done -eq $totalFiles -or ($done % 25 -eq 0)) {
                    Write-Host "    Uploaded $done/$totalFiles assets..."
                }
            }
        }
    } else {
        Write-Info "Uploading $totalFiles static asset(s) in $($buckets.Count) batch(es)..."
        $batchNum = 0
        foreach ($bucket in $buckets) {
            $batchNum++
            $hashes = @($bucket)
            $res = Invoke-AssetUploadWithRetry -ScriptBlock {
                $form = New-Object System.Net.Http.MultipartFormDataContent
                try {
                    foreach ($hash in $hashes) {
                        $entry = $hashMap[$hash]
                        if (-not $entry) { throw "Asset hash $hash missing from bundle metadata." }
                        $absPath = Join-Path $webVaultDir ($entry.RelPath.Replace('/', [IO.Path]::DirectorySeparatorChar))
                        $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($absPath))
                        $part = New-Object System.Net.Http.StringContent($b64, $script:Utf8NoBom)
                        $part.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse($entry.ContentType)
                        Add-MultipartPart -Form $form -Part $part -Name $hash -FileName $hash
                    }
                    return Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/workers/assets/upload?base64=true" -RawContent $form -BearerToken $uploadJwt
                } finally {
                    $form.Dispose()
                }
            }
            $newJwt = Get-Prop $res 'jwt'
            if ($newJwt) { $completionJwt = $newJwt }
            Write-Host "    Uploaded batch $batchNum/$($buckets.Count) ($($hashes.Count) files)"
        }
    }

    Write-Ok "Uploaded $totalFiles static asset(s)"
    return $completionJwt
}

function Invoke-AssetUploadWithRetry {
    param([scriptblock]$ScriptBlock)
    $maxAttempts = 4
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        try {
            return & $ScriptBlock
        } catch {
            if ($attempt -eq $maxAttempts) { throw }
            $delay = [Math]::Pow(2, $attempt)
            Write-Warn "Asset upload attempt $attempt failed, retrying in ${delay}s..."
            Start-Sleep -Seconds $delay
        }
    }
}

# --- Deploy / Update Command ---

function Invoke-Deploy {
    param(
        [string]$Version = '',
        [string]$LocalBundle = '',
        [Nullable[bool]]$EnableR2 = $null,
        [string]$R2Bucket = '',
        [Nullable[bool]]$EnableEmail = $null,
        [string]$RsaKeyFile = ''
    )

    Ensure-Auth

    # Check existing Worker state
    $existingService = Get-WorkerService
    $existingSettings = if ($existingService) { Get-WorkerSettings } else { $null }
    $isFirstDeploy = ($null -eq $existingService)

    if ($isFirstDeploy -and -not $script:State.Yes) {
        $prevWorkerName = $script:State.WorkerName
        $chosenName = Read-Prompt 'Worker name' $script:State.WorkerName
        Assert-ValidWorkerName $chosenName
        $script:State.WorkerName = $chosenName
        if ($chosenName -ne $prevWorkerName) {
            $existingService = Get-WorkerService -WorkerName $chosenName
            $existingSettings = if ($existingService) { Get-WorkerSettings -WorkerName $chosenName } else { $null }
            $isFirstDeploy = ($null -eq $existingService)
        }
        if ($isFirstDeploy) {
            if (-not $script:State.D1Name) { $script:State.D1Name = $script:State.WorkerName }
            if ($null -eq $EnableR2) {
                $EnableR2 = Read-Confirm 'Enable R2 file storage for attachments & file Sends? (requires R2 activated in Cloudflare)' $false
            }
            if ($null -eq $EnableEmail) {
                $EnableEmail = Read-Confirm 'Enable Cloudflare Email Service binding (EMAIL)?' $false
            }
        }
    }

    $workerName = $script:State.WorkerName
    $existingDbId = $null
    $existingR2 = $null
    $existingEmail = $false
    $existingMigrationTag = $null

    $defEnv = Get-Prop $existingService 'default_environment'
    $svcScript = Get-Prop $defEnv 'script'
    $existingMigrationTag = Get-Prop $svcScript 'migration_tag'

    $existingBindings = Get-Prop $existingSettings 'bindings'
    if ($existingBindings) {
        foreach ($b in @($existingBindings)) {
            if ($b.type -eq 'd1' -and $b.name -eq 'DB') { $existingDbId = Get-D1BindingId $b }
            elseif ($b.type -eq 'r2_bucket' -and $b.name -eq 'STORAGE') { $existingR2 = Get-Prop $b 'bucket_name' }
            elseif ($b.type -eq 'send_email' -and $b.name -eq 'EMAIL') { $existingEmail = $true }
        }
    }

    $useR2 = if ($null -ne $EnableR2) { [bool]$EnableR2 } else { [bool]$existingR2 }
    $r2BucketName = if ($R2Bucket) { $R2Bucket } elseif ($existingR2) { $existingR2 } else { $workerName }
    $useEmail = if ($null -ne $EnableEmail) { [bool]$EnableEmail } else { $existingEmail }
    $d1Name = if ($script:State.D1Name) { $script:State.D1Name } else { $workerName }

    $tempDir = Join-Path ([IO.Path]::GetTempPath()) ("vwcf-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
    [IO.Directory]::CreateDirectory($tempDir) | Out-Null

    try {
        $archivePath = Resolve-ReleaseBundle -Version $Version -LocalBundle $LocalBundle -TempDir $tempDir
        $bundleDir = Extract-Bundle -ArchivePath $archivePath -DestDir $tempDir
        $bundle = [IO.File]::ReadAllText((Join-Path $bundleDir 'bundle.json'), $script:Utf8NoBom) | ConvertFrom-Json

        Write-Host ''
        Write-Color "  Deploying vwcf v$($bundle.version) (Vaultwarden $($bundle.vaultwarden), web vault $($bundle.webVault)) -> $workerName" 'Cyan'

        # 1. Ensure D1 database & optional R2 bucket exist
        $dbId = if ($existingDbId) {
            Write-Ok "Using Worker's bound D1 database ($existingDbId)"
            $existingDbId
        } else {
            Ensure-D1Database -DbName $d1Name
        }

        if ($useR2) {
            Ensure-R2Bucket -BucketName $r2BucketName
        }

        # 2. Upload static assets before mutating D1 schema so a failed upload leaves D1 untouched
        $completionJwt = Upload-StaticAssets -WorkerName $workerName -BundleDir $bundleDir

        # 3. Apply pending D1 migrations immediately before Worker upload
        Apply-D1Migrations -DbId $dbId -BundleDir $bundleDir

        # 4. Build Worker metadata & upload script + WASM
        Write-Info "Uploading Worker '$workerName'..."
        $bindings = New-Object 'System.Collections.Generic.List[object]'
        $bindings.Add(@{ type = 'assets'; name = 'ASSETS' })
        $bindings.Add(@{ type = 'd1'; name = 'DB'; database_id = $dbId })
        $bindings.Add(@{
            type       = 'durable_object_namespace'
            name       = $bundle.durable_object.binding
            class_name = $bundle.durable_object.class_name
        })
        foreach ($rl in @($bundle.ratelimits)) {
            $bindings.Add(@{
                type         = 'ratelimit'
                name         = $rl.name
                namespace_id = $rl.namespace_id
                simple       = @{ limit = [int]$rl.simple.limit; period = [int]$rl.simple.period }
            })
        }
        if ($useR2) {
            $bindings.Add(@{ type = 'r2_bucket'; name = 'STORAGE'; bucket_name = $r2BucketName })
        }
        if ($useEmail) {
            $bindings.Add(@{ type = 'send_email'; name = 'EMAIL' })
        }

        $headersText = [IO.File]::ReadAllText((Join-Path $bundleDir 'headers.txt'), $script:Utf8NoBom)
        $runFirst = New-Object 'System.Collections.Generic.List[string]'
        foreach ($p in @($bundle.run_worker_first)) { $runFirst.Add([string]$p) }

        $enableObservability = $false
        if ($env:ENABLE_OBSERVABILITY) {
            $obsNorm = $env:ENABLE_OBSERVABILITY.Trim().ToLowerInvariant()
            $enableObservability = ($obsNorm -in @('true', '1', 'yes'))
        }

        $metadata = [ordered]@{
            main_module        = $bundle.main_module
            compatibility_date = $bundle.compatibility_date
            bindings           = $bindings
            keep_bindings      = @('plain_text', 'json', 'secret_text', 'secret_key')
            assets             = @{
                jwt    = $completionJwt
                config = @{
                    run_worker_first = $runFirst
                    _headers         = $headersText
                }
            }
            observability      = @{ enabled = $enableObservability }
        }

        $targetTag = $bundle.durable_object.migration_tag
        if ($existingMigrationTag -ne $targetTag) {
            $newClasses = New-Object 'System.Collections.Generic.List[string]'
            foreach ($c in @($bundle.durable_object.new_sqlite_classes)) { $newClasses.Add([string]$c) }
            $migObj = [ordered]@{
                new_tag = $targetTag
                steps   = @( @{ new_sqlite_classes = $newClasses } )
            }
            if ($existingMigrationTag) { $migObj['old_tag'] = $existingMigrationTag }
            $metadata['migrations'] = $migObj
        }

        Assert-ValidBundleModuleName -Name $bundle.main_module -Field 'main_module'
        Assert-ValidBundleModuleName -Name $bundle.wasm_module -Field 'wasm_module'
        $jsBytes = [IO.File]::ReadAllBytes((Join-Path (Join-Path $bundleDir 'build') $bundle.main_module))
        $wasmBytes = [IO.File]::ReadAllBytes((Join-Path (Join-Path $bundleDir 'build') $bundle.wasm_module))

        $form = New-Object System.Net.Http.MultipartFormDataContent
        try {
            $metaPart = New-Object System.Net.Http.StringContent(($metadata | ConvertTo-Json -Depth 20 -Compress), $script:Utf8NoBom, 'application/json')
            Add-MultipartPart -Form $form -Part $metaPart -Name 'metadata'

            $jsPart = New-Object System.Net.Http.ByteArrayContent(,$jsBytes)
            $jsPart.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/javascript+module')
            Add-MultipartPart -Form $form -Part $jsPart -Name $bundle.main_module -FileName $bundle.main_module

            $wasmPart = New-Object System.Net.Http.ByteArrayContent(,$wasmBytes)
            $wasmPart.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/wasm')
            Add-MultipartPart -Form $form -Part $wasmPart -Name $bundle.wasm_module -FileName $bundle.wasm_module

            $null = Invoke-CfApi -Method PUT -Path "/accounts/$($script:State.AccountId)/workers/scripts/$workerName" -RawContent $form
        } finally {
            $form.Dispose()
        }
        Write-Ok "Worker '$workerName' deployed"

        # 5. Cron trigger
        $crons = New-Object 'System.Collections.Generic.List[object]'
        foreach ($c in @($bundle.crons)) { $crons.Add(@{ cron = [string]$c }) }
        $cronJson = $crons | ConvertTo-Json -Depth 5 -Compress
        if (-not $cronJson.StartsWith('[')) { $cronJson = "[$cronJson]" }
        $null = Invoke-CfApi -Method PUT -Path "/accounts/$($script:State.AccountId)/workers/scripts/$workerName/schedules" -Body $cronJson
        Write-Ok "Configured cron trigger ($($bundle.crons -join ', '))"

        # 6. Enable workers.dev subdomain when no non-workers.dev custom domain exists; disable it otherwise
        $subdomain = Get-AccountSubdomain
        $domains = Get-WorkerDomains -WorkerName $workerName
        $hasNonWdev = Test-HasNonWorkersDevDomain -Domains $domains
        if ($subdomain) {
            try {
                if ($hasNonWdev) {
                    $null = Set-WorkerSubdomainEnabled -WorkerName $workerName -Enabled $false
                } else {
                    $null = Set-WorkerSubdomainEnabled -WorkerName $workerName -Enabled $true -Force:$isFirstDeploy
                }
            } catch {
                $action = if ($hasNonWdev) { 'disable' } else { 'enable' }
                Write-Warn "Could not $action workers.dev subdomain for '$workerName': $_"
            }
        }

        # 7. RSA_KEY secret
        $secrets = Get-WorkerSecrets -WorkerName $workerName
        $hasRsa = @($secrets | Where-Object { $_.name -eq 'RSA_KEY' }).Count -gt 0
        if ($RsaKeyFile) {
            if (-not (Test-Path -LiteralPath $RsaKeyFile)) { throw "RSA key file not found: $RsaKeyFile" }
            $pem = [IO.File]::ReadAllText($RsaKeyFile, $script:Utf8NoBom)
            Set-WorkerSecret -WorkerName $workerName -Name 'RSA_KEY' -Value $pem
            Write-Ok "Uploaded RSA_KEY from $RsaKeyFile"
        } elseif (-not $hasRsa) {
            Write-Info 'Generating 2048-bit RSA_KEY secret...'
            $pem = New-RsaPrivateKeyPem
            Set-WorkerSecret -WorkerName $workerName -Name 'RSA_KEY' -Value $pem
            Write-Ok 'Created RSA_KEY secret'
        } else {
            Write-Ok 'Kept existing RSA_KEY secret'
        }

        # Print summary
        Write-Host ''
        Write-Color '  Deployment complete!' 'Green'
        if ($domains.Count -gt 0) {
            foreach ($d in $domains) { Write-Host "  Vault URL: https://$($d.hostname)" }
        }
        if ($subdomain -and -not $hasNonWdev) {
            Write-Host "  workers.dev URL: https://$workerName.$subdomain.workers.dev"
        }
        if ($isFirstDeploy) {
            Write-Host ''
            Write-Warn 'Next step: Open the URL above and create your account, then disable sign-ups (SIGNUPS_ALLOWED=false).'
        }
    } finally {
        if (Test-Path -LiteralPath $tempDir) { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# --- Status Command ---

function Invoke-Status {
    Ensure-Auth
    $workerName = $script:State.WorkerName
    $settings = Get-WorkerSettings -WorkerName $workerName
    if (-not $settings) {
        Write-Warn "Worker '$workerName' is not deployed on account $($script:State.AccountId)."
        return
    }
    $secrets = Get-WorkerSecrets -WorkerName $workerName
    $subdomain = Get-AccountSubdomain
    $subEnabled = $true
    if ($subdomain) {
        try {
            $subStatus = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/scripts/$workerName/subdomain" -AllowNotFound
            if ($null -ne $subStatus) { $subEnabled = [bool](Get-Prop $subStatus 'enabled') }
        } catch {}
    }
    $domains = Get-WorkerDomains -WorkerName $workerName
    $schedules = Invoke-CfApi -Method GET -Path "/accounts/$($script:State.AccountId)/workers/scripts/$workerName/schedules" -AllowNotFound

    $dbId = $null; $r2 = $null; $email = $false
    $vars = [ordered]@{}
    foreach ($b in @(Get-Prop $settings 'bindings')) {
        if ($null -eq $b) { continue }
        switch ($b.type) {
            'd1' { $dbId = Get-D1BindingId $b }
            'r2_bucket' { if ($b.name -eq 'STORAGE') { $r2 = Get-Prop $b 'bucket_name' } }
            'send_email' { if ($b.name -eq 'EMAIL') { $email = $true } }
            'plain_text' { $vars[$b.name] = Get-Prop $b 'text' }
        }
    }

    Write-Host ''
    Write-Color "  vwcf status ($workerName)" 'Cyan'
    if ($domains.Count -gt 0) {
        Write-Host ("  Custom domains: " + (($domains | ForEach-Object { "https://$($_.hostname)" }) -join ', '))
    }
    if ($subdomain) {
        if ($subEnabled) {
            Write-Host "  workers.dev:    https://$workerName.$subdomain.workers.dev"
        } else {
            Write-Host '  workers.dev:    disabled'
        }
    }
    Write-Host "  D1 database:    $(if ($dbId) { $dbId } else { '(none)' })"
    Write-Host "  R2 storage:     $(if ($r2) { "enabled ($r2)" } else { 'disabled' })"
    Write-Host "  Email binding:  $(if ($email) { 'enabled (EMAIL)' } else { 'disabled' })"

    $schedList = Get-Prop $schedules 'schedules'
    if ($schedList) {
        Write-Host ("  Cron triggers:  " + ((@($schedList) | ForEach-Object { $_.cron }) -join ', '))
    }

    $secretNames = @($secrets | ForEach-Object { $_.name } | Sort-Object)
    Write-Host ("  Secrets:        " + $(if ($secretNames.Count) { $secretNames -join ', ' } else { '(none)' }))

    if ($vars.Count -gt 0) {
        Write-Host '  Variables:'
        foreach ($k in ($vars.Keys | Sort-Object)) {
            Write-Host "    $k = $($vars[$k])"
        }
    } else {
        Write-Host '  Variables:      (using defaults)'
    }

    if ($dbId) {
        try {
            $migs = Invoke-D1Query -DbId $dbId -Sql 'SELECT COUNT(*) AS count FROM "d1_migrations";'
            $cnt = $migs[0].results[0].count
            Write-Host "  D1 migrations:  $cnt applied"
        } catch {}
    }

    $probeUrl = if ($domains.Count -gt 0) { "https://$($domains[0].hostname)" } elseif ($subdomain) { "https://$workerName.$subdomain.workers.dev" } else { $null }
    if ($probeUrl -and $script:CfApiBase -like 'https://api.cloudflare.com*') {
        try {
            $alive = Invoke-HttpRaw -Method GET -Url "$probeUrl/alive"
            $ver = Invoke-HttpRaw -Method GET -Url "$probeUrl/api/version"
            if ($alive.Status -eq 200) {
                Write-Ok "Health check: /alive OK, version $($ver.Body.Trim())"
            } else {
                Write-Warn "Health check: /alive returned HTTP $($alive.Status)"
            }
        } catch {
            Write-Warn "Health check failed: $_"
        }
    }
}

# --- Config & Secrets Management ---

function Invoke-ConfigCli {
    param([string[]]$SubArgs = @())
    if ($null -eq $SubArgs) { $SubArgs = @() }
    Ensure-Auth
    $workerName = $script:State.WorkerName

    if ($SubArgs.Count -eq 0) {
        Show-ConfigMenu
        return
    }

    $action = $SubArgs[0].ToLowerInvariant()
    switch ($action) {
        'list' {
            $settings = Get-WorkerSettings -WorkerName $workerName
            if (-not $settings) { throw "Worker '$workerName' not found." }
            $secrets = Get-WorkerSecrets -WorkerName $workerName
            Write-Color '  Variables:' 'Cyan'
            foreach ($b in @($settings.bindings | Where-Object { $_.type -eq 'plain_text' } | Sort-Object name)) {
                Write-Host "    $($b.name)=$($b.text)"
            }
            Write-Color '  Secrets:' 'Cyan'
            foreach ($s in @($secrets | Sort-Object name)) {
                Write-Host "    $($s.name) (set)"
            }
        }
        'set' {
            if ($SubArgs.Count -lt 2) { throw 'Usage: config set KEY=VALUE [KEY2=VALUE2 ...]' }
            $toSet = @{}
            for ($i = 1; $i -lt $SubArgs.Count; $i++) {
                $pair = $SubArgs[$i]
                $eq = $pair.IndexOf('=')
                if ($eq -lt 1) { throw "Expected KEY=VALUE, got '$pair'" }
                $toSet[$pair.Substring(0, $eq)] = $pair.Substring($eq + 1)
            }
            Patch-WorkerBindings -WorkerName $workerName -SetVars $toSet
            Write-Ok ("Updated variable(s): " + ($toSet.Keys -join ', '))
        }
        'unset' {
            if ($SubArgs.Count -lt 2) { throw 'Usage: config unset KEY [KEY2 ...]' }
            $keys = @($SubArgs[1..($SubArgs.Count - 1)])
            Patch-WorkerBindings -WorkerName $workerName -UnsetVars $keys
            Write-Ok ("Removed variable(s): " + ($keys -join ', '))
        }
        'set-secret' {
            if ($SubArgs.Count -lt 2) { throw 'Usage: config set-secret KEY [VALUE | --generate]' }
            $key = $SubArgs[1]
            $val = $null
            if ($SubArgs.Count -ge 3) {
                if ($SubArgs[2] -eq '--generate') {
                    $val = New-RandomToken 48
                    Write-Host "  Generated $key (save this somewhere safe!):"
                    Write-Color "  $val" 'Yellow'
                } else {
                    $val = $SubArgs[2]
                }
            } else {
                $val = Read-SecretPrompt "Enter value for secret $key"
            }
            if (-not $val) { throw 'Secret value cannot be empty.' }
            Set-WorkerSecret -WorkerName $workerName -Name $key -Value $val
            Write-Ok "Updated secret $key"
        }
        'unset-secret' {
            if ($SubArgs.Count -lt 2) { throw 'Usage: config unset-secret KEY' }
            Remove-WorkerSecret -WorkerName $workerName -Name $SubArgs[1]
            Write-Ok "Removed secret $($SubArgs[1])"
        }
        default { throw "Unknown config subcommand: $action" }
    }
}

function Show-ConfigMenu {
    $workerName = $script:State.WorkerName
    while ($true) {
        $settings = Get-WorkerSettings -WorkerName $workerName
        if (-not $settings) { Write-Warn "Worker '$workerName' is not deployed yet."; return }
        $secrets = Get-WorkerSecrets -WorkerName $workerName
        $vars = @{}
        foreach ($b in @($settings.bindings | Where-Object { $_.type -eq 'plain_text' })) { $vars[$b.name] = $b.text }
        $hasAdmin = @($secrets | Where-Object { $_.name -eq 'ADMIN_TOKEN' }).Count -gt 0

        $signups = if ($vars.ContainsKey('SIGNUPS_ALLOWED')) { $vars['SIGNUPS_ALLOWED'] } else { 'true (default)' }
        $domainVal = if ($vars.ContainsKey('DOMAIN')) { $vars['DOMAIN'] } else { '(auto)' }
        $smtpVal = if ($vars.ContainsKey('SMTP_HOST')) { $vars['SMTP_HOST'] } else { '(not configured)' }
        $pushVal = if ($vars['PUSH_ENABLED'] -eq 'true') { 'enabled' } else { 'disabled' }

        Write-Host ''
        Write-Color "  Settings & Secrets ($workerName)" 'Cyan'
        Write-Host "    1) Toggle SIGNUPS_ALLOWED        [$signups]"
        Write-Host "    2) Set DOMAIN                    [$domainVal]"
        Write-Host "    3) Configure Admin panel         [ADMIN_TOKEN: $(if ($hasAdmin) { 'enabled' } else { 'disabled' })]"
        Write-Host "    4) Configure SMTP email          [$smtpVal]"
        Write-Host "    5) Configure mobile push relay   [$pushVal]"
        Write-Host '    6) Set or unset any variable'
        Write-Host '    7) Set or remove any secret'
        Write-Host '    0) Back'
        Write-Host ''
        $choice = Read-Prompt 'Choose an option' '0'
        switch ($choice) {
            '1' {
                $next = if ($vars['SIGNUPS_ALLOWED'] -eq 'false') { 'true' } else { 'false' }
                Patch-WorkerBindings -WorkerName $workerName -SetVars @{ SIGNUPS_ALLOWED = $next }
                Write-Ok "SIGNUPS_ALLOWED set to $next"
            }
            '2' {
                if ($vars['DOMAIN']) { Write-Host "  Current DOMAIN: $($vars['DOMAIN'])" }
                $d = Read-Prompt "Vault URL (e.g. https://vault.example.com, '-' to unset, blank to cancel)"
                if ($d -eq '-') {
                    Patch-WorkerBindings -WorkerName $workerName -UnsetVars @('DOMAIN')
                    Write-Ok 'DOMAIN unset'
                } elseif ($d) {
                    if ($d -notmatch '^https?://') { $d = "https://$d" }
                    Patch-WorkerBindings -WorkerName $workerName -SetVars @{ DOMAIN = $d.TrimEnd('/') }
                    Write-Ok "DOMAIN set to $($d.TrimEnd('/'))"
                }
            }
            '3' {
                Write-Host '    a) Generate a strong random ADMIN_TOKEN (recommended for Free plan)'
                Write-Host '    b) Enter custom ADMIN_TOKEN (or Argon2 PHC hash)'
                Write-Host '    c) Disable /admin (remove ADMIN_TOKEN)'
                $sub = (Read-Prompt 'Action' 'a').ToLowerInvariant()
                if ($sub -eq 'a') {
                    $tok = New-RandomToken 48
                    Set-WorkerSecret -WorkerName $workerName -Name 'ADMIN_TOKEN' -Value $tok
                    Write-Ok 'Enabled /admin with a generated ADMIN_TOKEN.'
                    Write-Color "  Save this token now (it cannot be read back): $tok" 'Yellow'
                } elseif ($sub -eq 'b') {
                    $tok = Read-SecretPrompt 'Enter ADMIN_TOKEN'
                    if ($tok) { Set-WorkerSecret -WorkerName $workerName -Name 'ADMIN_TOKEN' -Value $tok; Write-Ok 'Updated ADMIN_TOKEN' }
                } elseif ($sub -eq 'c') {
                    Remove-WorkerSecret -WorkerName $workerName -Name 'ADMIN_TOKEN'
                    Write-Ok 'Removed ADMIN_TOKEN (/admin disabled)'
                }
            }
            '4' {
                $hostVal = Read-Prompt 'SMTP_HOST (e.g. smtp.example.com)' $vars['SMTP_HOST']
                if (-not $hostVal) { continue }
                $secMode = Read-Prompt 'SMTP_SECURITY (starttls / force_tls)' $(if ($vars['SMTP_SECURITY']) { $vars['SMTP_SECURITY'] } else { 'starttls' })
                $defPort = if ($secMode -eq 'force_tls') { '465' } else { '587' }
                $portVal = Read-Prompt 'SMTP_PORT' $(if ($vars['SMTP_PORT']) { $vars['SMTP_PORT'] } else { $defPort })
                $fromVal = Read-Prompt 'SMTP_FROM (sender email)' $vars['SMTP_FROM']
                $fromName = Read-Prompt 'SMTP_FROM_NAME' $(if ($vars['SMTP_FROM_NAME']) { $vars['SMTP_FROM_NAME'] } else { 'Vaultwarden' })
                $userVal = Read-Prompt 'SMTP_USERNAME (optional)' $vars['SMTP_USERNAME']
                $toSet = @{
                    SMTP_HOST      = $hostVal
                    SMTP_SECURITY  = $secMode
                    SMTP_PORT      = $portVal
                    SMTP_FROM      = $fromVal
                    SMTP_FROM_NAME = $fromName
                }
                if ($userVal) { $toSet['SMTP_USERNAME'] = $userVal }
                Patch-WorkerBindings -WorkerName $workerName -SetVars $toSet
                if ($userVal) {
                    $pass = Read-SecretPrompt 'SMTP_PASSWORD (leave blank to keep unchanged)'
                    if ($pass) { Set-WorkerSecret -WorkerName $workerName -Name 'SMTP_PASSWORD' -Value $pass }
                }
                Write-Ok 'SMTP settings updated'
            }
            '5' {
                $enable = Read-Confirm 'Enable Bitwarden mobile push notifications?' ($vars['PUSH_ENABLED'] -eq 'true')
                if (-not $enable) {
                    Patch-WorkerBindings -WorkerName $workerName -SetVars @{ PUSH_ENABLED = 'false' }
                    Write-Ok 'Push notifications disabled'
                    continue
                }
                $region = (Read-Prompt 'Bitwarden push region (us / eu)' 'us').ToLowerInvariant()
                $installId = Read-Prompt 'PUSH_INSTALLATION_ID (from bitwarden.com/host)' $vars['PUSH_INSTALLATION_ID']
                $installKey = Read-SecretPrompt 'PUSH_INSTALLATION_KEY (leave blank to keep unchanged)'
                $toSet = @{ PUSH_ENABLED = 'true'; PUSH_INSTALLATION_ID = $installId }
                if ($region -eq 'eu') {
                    $toSet['PUSH_RELAY_URI'] = 'https://push.bitwarden.eu'
                    $toSet['PUSH_IDENTITY_URI'] = 'https://identity.bitwarden.eu'
                } else {
                    $toSet['PUSH_RELAY_URI'] = 'https://push.bitwarden.com'
                    $toSet['PUSH_IDENTITY_URI'] = 'https://identity.bitwarden.com'
                }
                Patch-WorkerBindings -WorkerName $workerName -SetVars $toSet
                if ($installKey) { Set-WorkerSecret -WorkerName $workerName -Name 'PUSH_INSTALLATION_KEY' -Value $installKey }
                Write-Ok 'Mobile push notifications configured'
            }
            '6' {
                $k = Read-Prompt 'Variable name (e.g. ICON_SERVICE)'
                if (-not $k) { continue }
                if ($vars.ContainsKey($k)) { Write-Host "  Current value: $($vars[$k])" }
                $v = Read-Prompt "Value for $k ('-' to unset, blank to cancel)"
                if ($v -eq '-') {
                    Patch-WorkerBindings -WorkerName $workerName -UnsetVars @($k)
                    Write-Ok "Unset $k"
                } elseif ($v) {
                    Patch-WorkerBindings -WorkerName $workerName -SetVars @{ $k = $v }
                    Write-Ok "Set $k=$v"
                }
            }
            '7' {
                $k = Read-Prompt 'Secret name (e.g. YUBICO_SECRET_KEY)'
                if (-not $k) { continue }
                $v = Read-SecretPrompt "Secret value for $k (leave empty to remove)"
                if ($v) {
                    Set-WorkerSecret -WorkerName $workerName -Name $k -Value $v
                    Write-Ok "Set secret $k"
                } elseif (Read-Confirm "Remove secret $k?" $false) {
                    Remove-WorkerSecret -WorkerName $workerName -Name $k
                    Write-Ok "Removed secret $k"
                }
            }
            '0' { return }
        }
    }
}

# --- Optional Bindings (R2 & Email Service) ---

function Invoke-BindingsCli {
    param([string[]]$SubArgs = @())
    if ($null -eq $SubArgs) { $SubArgs = @() }
    Ensure-Auth
    $workerName = $script:State.WorkerName

    if ($SubArgs.Count -eq 0) {
        Show-BindingsMenu
        return
    }
    if ($SubArgs.Count -lt 2) { throw 'Usage: bindings <r2|email> <enable|disable> [bucket_name]' }
    $target = $SubArgs[0].ToLowerInvariant()
    $act = $SubArgs[1].ToLowerInvariant()

    if ($target -eq 'r2' -and $act -eq 'enable') {
        $bucket = if ($SubArgs.Count -ge 3) { $SubArgs[2] } else { $workerName }
        Ensure-R2Bucket -BucketName $bucket
        Patch-WorkerBindings -WorkerName $workerName -SetR2Bucket $bucket
        Write-Ok "Enabled R2 binding STORAGE -> '$bucket'"
    } elseif ($target -eq 'r2' -and $act -eq 'disable') {
        Patch-WorkerBindings -WorkerName $workerName -RemoveR2
        Write-Ok 'Disabled R2 binding STORAGE (bucket data was not deleted)'
    } elseif ($target -eq 'email' -and $act -eq 'enable') {
        Patch-WorkerBindings -WorkerName $workerName -AddEmail
        Write-Ok 'Enabled Cloudflare Email Service binding EMAIL (set SMTP_FROM to a verified domain address)'
    } elseif ($target -eq 'email' -and $act -eq 'disable') {
        Patch-WorkerBindings -WorkerName $workerName -RemoveEmail
        Write-Ok 'Disabled Cloudflare Email Service binding EMAIL'
    } else {
        throw "Unknown bindings command: $($SubArgs -join ' ')"
    }
}

function Show-BindingsMenu {
    $workerName = $script:State.WorkerName
    while ($true) {
        $settings = Get-WorkerSettings -WorkerName $workerName
        if (-not $settings) { Write-Warn "Worker '$workerName' is not deployed yet."; return }
        $r2 = $null; $email = $false
        foreach ($b in @($settings.bindings)) {
            if ($b.type -eq 'r2_bucket' -and $b.name -eq 'STORAGE') { $r2 = $b.bucket_name }
            if ($b.type -eq 'send_email' -and $b.name -eq 'EMAIL') { $email = $true }
        }
        Write-Host ''
        Write-Color "  Optional Bindings ($workerName)" 'Cyan'
        Write-Host "    1) R2 file storage (STORAGE)          [$(if ($r2) { "enabled: $r2" } else { 'disabled' })]"
        Write-Host "    2) Cloudflare Email Service (EMAIL)   [$(if ($email) { 'enabled' } else { 'disabled' })]"
        Write-Host '    0) Back'
        Write-Host ''
        $c = Read-Prompt 'Choose an option' '0'
        if ($c -eq '1') {
            if ($r2) {
                if (Read-Confirm "Disable R2 binding STORAGE ('$r2')?" $false) {
                    Patch-WorkerBindings -WorkerName $workerName -RemoveR2
                    Write-Ok 'Disabled R2 binding STORAGE'
                }
            } else {
                $bucket = Read-Prompt 'R2 bucket name' $workerName
                Ensure-R2Bucket -BucketName $bucket
                Patch-WorkerBindings -WorkerName $workerName -SetR2Bucket $bucket
                Write-Ok "Enabled R2 binding STORAGE -> '$bucket'"
            }
        } elseif ($c -eq '2') {
            if ($email) {
                if (Read-Confirm 'Disable Cloudflare Email Service binding (EMAIL)?' $false) {
                    Patch-WorkerBindings -WorkerName $workerName -RemoveEmail
                    Write-Ok 'Disabled EMAIL binding'
                }
            } else {
                Patch-WorkerBindings -WorkerName $workerName -AddEmail
                Write-Ok 'Enabled EMAIL binding. Set SMTP_FROM in Settings to a verified sending domain address.'
            }
        } elseif ($c -eq '0') { return }
    }
}

# --- Custom Domains ---

function Find-ZoneForHostname {
    param([string]$Hostname)
    $labels = $Hostname.Split('.')
    for ($i = 0; $i -le ($labels.Length - 2); $i++) {
        $candidate = ($labels[$i..($labels.Length - 1)]) -join '.'
        $res = Invoke-CfApi -Method GET -Path "/zones?account.id=$($script:State.AccountId)&name=$([Uri]::EscapeDataString($candidate))" -AllowNotFound
        foreach ($z in @($res)) {
            if ($null -ne $z -and (Get-Prop $z 'name') -eq $candidate) { return $z }
        }
    }
    return $null
}

function Add-CustomDomain {
    param([string]$Hostname, [bool]$SetDomainVar = $true)
    $hostClean = $Hostname.Trim().ToLowerInvariant() -replace '^https?://', '' -replace '/.*$', ''
    $zone = Find-ZoneForHostname -Hostname $hostClean
    if (-not $zone) {
        throw "No matching Cloudflare zone found on your account for '$hostClean'. Add the domain to Cloudflare first (and ensure your token has Zone:Read + Zone:Workers Routes:Edit)."
    }
    $existingDomains = Get-WorkerDomains
    $alreadyAttached = (@($existingDomains | Where-Object { $_.hostname -eq $hostClean }).Count -gt 0)
    Write-Info "Attaching '$hostClean' (zone $($zone.name)) to '$($script:State.WorkerName)'..."
    $attached = Invoke-CfApi -Method PUT -Path "/accounts/$($script:State.AccountId)/workers/domains" -Body @{
        hostname    = $hostClean
        service     = $script:State.WorkerName
        zone_id     = $zone.id
        environment = 'production'
    }
    $attachedId = Get-Prop $attached 'id'
    Write-Ok "Attached custom domain https://$hostClean"
    if ($SetDomainVar) {
        try {
            Patch-WorkerBindings -WorkerName $script:State.WorkerName -SetVars @{ DOMAIN = "https://$hostClean" }
            Write-Ok "Set DOMAIN=https://$hostClean"
        } catch {
            $patchErr = $_
            if (-not $alreadyAttached -and $attachedId) {
                try {
                    $null = Invoke-CfApi -Method DELETE -Path "/accounts/$($script:State.AccountId)/workers/domains/$attachedId" -AllowNotFound
                    Write-Warn "Rolled back custom domain attachment for https://$hostClean after DOMAIN update failed."
                } catch {
                    Write-Warn "Custom domain https://$hostClean is still attached and updating DOMAIN failed. Re-run 'domain add $hostClean' or 'config set DOMAIN=https://$hostClean'."
                }
            } else {
                Write-Warn "Custom domain https://$hostClean is attached, but updating DOMAIN failed. Re-run 'config set DOMAIN=https://$hostClean' to finish."
            }
            throw $patchErr
        }
    }
    if (-not (Test-IsWorkersDevHost $hostClean)) {
        try {
            if (Set-WorkerSubdomainEnabled -WorkerName $script:State.WorkerName -Enabled $false) {
                Write-Ok 'Disabled workers.dev subdomain'
            }
        } catch {
            Write-Warn "Could not disable workers.dev subdomain for '$($script:State.WorkerName)': $_"
        }
    }
}

function Remove-CustomDomain {
    param([string]$Hostname)
    $hostClean = $Hostname.Trim().ToLowerInvariant() -replace '^https?://', '' -replace '/.*$', ''
    $domains = Get-WorkerDomains
    $target = @($domains | Where-Object { $_.hostname -eq $hostClean }) | Select-Object -First 1
    if (-not $target) { throw "Custom domain '$hostClean' is not attached to '$($script:State.WorkerName)'." }
    $null = Invoke-CfApi -Method DELETE -Path "/accounts/$($script:State.AccountId)/workers/domains/$($target.id)"
    Write-Ok "Detached custom domain $hostClean"

    # Clear DOMAIN variable if it still points to the removed custom domain
    $settings = Get-WorkerSettings
    foreach ($b in @(Get-Prop $settings 'bindings')) {
        if ($null -ne $b -and $b.type -eq 'plain_text' -and $b.name -eq 'DOMAIN') {
            $curDomain = (Get-Prop $b 'text')
            if ($curDomain -and ($curDomain.TrimEnd('/').ToLowerInvariant() -in @("https://$hostClean", "http://$hostClean"))) {
                Patch-WorkerBindings -WorkerName $script:State.WorkerName -UnsetVars @('DOMAIN')
                Write-Ok "Cleared DOMAIN variable (was $curDomain)"
            }
        }
    }

    # Re-enable workers.dev subdomain when no non-workers.dev custom domains remain
    $remaining = Get-WorkerDomains
    if (-not (Test-HasNonWorkersDevDomain -Domains $remaining)) {
        $subdomain = Get-AccountSubdomain
        if ($subdomain) {
            try {
                if (Set-WorkerSubdomainEnabled -WorkerName $script:State.WorkerName -Enabled $true) {
                    Write-Ok "Re-enabled workers.dev subdomain (https://$($script:State.WorkerName).$subdomain.workers.dev)"
                }
            } catch {
                Write-Warn "Could not re-enable workers.dev subdomain for '$($script:State.WorkerName)': $_"
            }
        }
    }
}

function Invoke-DomainCli {
    param([string[]]$SubArgs = @())
    if ($null -eq $SubArgs) { $SubArgs = @() }
    Ensure-Auth
    if ($SubArgs.Count -eq 0) {
        Show-DomainMenu
        return
    }
    $act = $SubArgs[0].ToLowerInvariant()
    switch ($act) {
        'list' {
            $domains = Get-WorkerDomains
            if ($domains.Count -eq 0) { Write-Host '  No custom domains attached.'; return }
            foreach ($d in $domains) { Write-Host "  https://$($d.hostname) (id: $($d.id))" }
        }
        'add' {
            if ($SubArgs.Count -lt 2) { throw 'Usage: domain add <hostname> [--no-set-domain]' }
            $setVar = -not ($SubArgs -contains '--no-set-domain')
            Add-CustomDomain -Hostname $SubArgs[1] -SetDomainVar $setVar
        }
        'remove' {
            if ($SubArgs.Count -lt 2) { throw 'Usage: domain remove <hostname>' }
            Remove-CustomDomain -Hostname $SubArgs[1]
        }
        default { throw "Unknown domain subcommand: $act" }
    }
}

function Show-DomainMenu {
    while ($true) {
        $domains = Get-WorkerDomains
        Write-Host ''
        Write-Color "  Custom Domains ($($script:State.WorkerName))" 'Cyan'
        if ($domains.Count -eq 0) {
            Write-Host '  Currently attached: (none)'
        } else {
            foreach ($d in $domains) { Write-Host "    - https://$($d.hostname)" }
        }
        Write-Host ''
        Write-Host '    1) Attach a custom domain'
        Write-Host '    2) Remove a custom domain'
        Write-Host '    0) Back'
        $c = Read-Prompt 'Choose an option' '0'
        if ($c -eq '1') {
            $h = Read-Prompt 'Hostname (e.g. vault.example.com)'
            if (-not $h) { continue }
            $setVar = Read-Confirm "Also set DOMAIN=https://$h on the Worker?" $true
            Add-CustomDomain -Hostname $h -SetDomainVar $setVar
        } elseif ($c -eq '2') {
            $h = Read-Prompt 'Hostname to remove'
            if ($h) { Remove-CustomDomain -Hostname $h }
        } elseif ($c -eq '0') { return }
    }
}

# --- D1 Backup ---

function Invoke-Backup {
    param([string]$OutputPath = '')
    Ensure-Auth
    $workerName = $script:State.WorkerName
    $settings = Get-WorkerSettings -WorkerName $workerName
    $dbId = $null
    foreach ($b in @(Get-Prop $settings 'bindings')) {
        if ($null -eq $b) { continue }
        if ($b.type -eq 'd1' -and $b.name -eq 'DB') { $dbId = Get-D1BindingId $b }
    }
    if (-not $dbId) {
        $d1Name = if ($script:State.D1Name) { $script:State.D1Name } else { $workerName }
        $db = Find-D1Database -DbName $d1Name
        if ($db) { $dbId = $db.uuid }
    }
    if (-not $dbId) { throw 'Could not find a D1 database for this Worker.' }

    if (-not $OutputPath) {
        $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $defaultOut = "vwcf-backup-$stamp.sql"
        $OutputPath = if ($script:State.Yes) { $defaultOut } else { Read-Prompt 'Backup output file' $defaultOut }
    }

    Write-Info "Exporting D1 database ($dbId)..."
    $bookmark = $null
    $signedUrl = $null
    for ($i = 0; $i -lt 120; $i++) {
        $body = @{ output_format = 'polling' }
        if ($bookmark) { $body['current_bookmark'] = $bookmark }
        $res = Invoke-CfApi -Method POST -Path "/accounts/$($script:State.AccountId)/d1/database/$dbId/export" -Body $body
        $atBm = Get-Prop $res 'at_bookmark'
        if ($atBm) { $bookmark = $atBm }
        $st = Get-Prop $res 'status'
        $expResult = Get-Prop $res 'result'
        $su = Get-Prop $expResult 'signed_url'
        if ($st -eq 'complete' -and $su) {
            $signedUrl = $su
            break
        }
        if ($st -eq 'error') {
            throw "D1 export failed: $(Get-Prop $res 'error')"
        }
        Start-Sleep -Seconds 1
    }
    if (-not $signedUrl) { throw 'Timed out waiting for D1 export.' }

    $absOut = if ([IO.Path]::IsPathRooted($OutputPath)) {
        [IO.Path]::GetFullPath($OutputPath)
    } else {
        [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutputPath))
    }
    Get-FileDownload -Url $signedUrl -DestPath $absOut
    $sizeKb = [Math]::Round((Get-Item -LiteralPath $absOut).Length / 1024, 1)
    Write-Ok "Saved SQL backup to $absOut ($sizeKb KiB)"
}

# --- Remove / Uninstall ---

function Invoke-Remove {
    param([switch]$DeleteDb, [switch]$DeleteR2)
    Ensure-Auth
    $workerName = $script:State.WorkerName
    $settings = Get-WorkerSettings -WorkerName $workerName

    $dbId = $null; $r2 = $null
    foreach ($b in @(Get-Prop $settings 'bindings')) {
        if ($null -eq $b) { continue }
        if ($b.type -eq 'd1' -and $b.name -eq 'DB') { $dbId = Get-D1BindingId $b }
        if ($b.type -eq 'r2_bucket' -and $b.name -eq 'STORAGE') { $r2 = Get-Prop $b 'bucket_name' }
    }
    if (-not $dbId) {
        $d1Name = if ($script:State.D1Name) { $script:State.D1Name } else { $workerName }
        $db = Find-D1Database -DbName $d1Name
        if ($db) { $dbId = $db.uuid }
    }

    if (-not $script:State.Yes) {
        Write-Host ''
        Write-Warn "This will delete Worker '$workerName'."
        $typed = Read-Prompt "Type '$workerName' to confirm"
        if ($typed -ne $workerName) {
            Write-Host '  Cancelled.'
            return
        }
        if ($dbId -and -not $DeleteDb) {
            $DeleteDb = Read-Confirm "Also PERMANENTLY delete D1 database ($dbId) and all vault data?" $false
        }
        if ($r2 -and -not $DeleteR2) {
            $DeleteR2 = Read-Confirm "Also delete R2 bucket '$r2'? (must be empty)" $false
        }
    }

    Write-Info "Deleting Worker '$workerName'..."
    $null = Invoke-CfApi -Method DELETE -Path "/accounts/$($script:State.AccountId)/workers/scripts/$workerName" -AllowNotFound
    Write-Ok "Deleted Worker '$workerName'"

    if ($DeleteDb -and $dbId) {
        Write-Info "Deleting D1 database ($dbId)..."
        try {
            $null = Invoke-CfApi -Method DELETE -Path "/accounts/$($script:State.AccountId)/d1/database/$dbId" -AllowNotFound
            Write-Ok "Deleted D1 database ($dbId)"
        } catch {
            Write-Err "Failed to delete D1 database '$dbId' (you can retry 'remove --delete-db'): $_"
            throw
        }
    }
    if ($DeleteR2 -and $r2) {
        Write-Info "Deleting R2 bucket '$r2'..."
        try {
            $null = Invoke-CfApi -Method DELETE -Path "/accounts/$($script:State.AccountId)/r2/buckets/$([Uri]::EscapeDataString($r2))"
            Write-Ok "Deleted R2 bucket '$r2'"
        } catch {
            Write-Warn "Could not delete R2 bucket '$r2' (ensure it is empty first): $_"
        }
    }
}

# --- Main Interactive TUI ---

function Show-MainMenu {
    Ensure-Auth
    while ($true) {
        $workerName = $script:State.WorkerName
        $settings = Get-WorkerSettings -WorkerName $workerName
        $secrets = @(if ($settings) { Get-WorkerSecrets -WorkerName $workerName })
        $subdomain = Get-AccountSubdomain
        $domains = @(if ($settings) { Get-WorkerDomains -WorkerName $workerName })

        $hasDb = $false; $r2Name = $null; $hasEmail = $false
        $menuBindings = Get-Prop $settings 'bindings'
        if ($menuBindings) {
            foreach ($b in @($menuBindings)) {
                if ($b.type -eq 'd1' -and $b.name -eq 'DB') { $hasDb = $true }
                if ($b.type -eq 'r2_bucket' -and $b.name -eq 'STORAGE') { $r2Name = Get-Prop $b 'bucket_name' }
                if ($b.type -eq 'send_email' -and $b.name -eq 'EMAIL') { $hasEmail = $true }
            }
        }
        $hasAdmin = @($secrets | Where-Object { $_.name -eq 'ADMIN_TOKEN' }).Count -gt 0
        $url = if ($domains.Count -gt 0) { "https://$($domains[0].hostname)" } elseif ($settings -and $subdomain) { "https://$workerName.$subdomain.workers.dev" } else { $null }

        Write-Host ''
        Write-Color '  =============================================' 'Cyan'
        Write-Color '     vwcf - Vaultwarden on Cloudflare Workers  ' 'Cyan'
        Write-Color '  =============================================' 'Cyan'
        $acctLabel = if ($script:State.AccountName) { "$($script:State.AccountName) ($($script:State.AccountId))" } else { $script:State.AccountId }
        Write-Host "  Account:   $acctLabel"
        if ($settings) {
            Write-Host "  Worker:    $workerName  [deployed$(if ($url) { " | $url" })]"
            Write-Host "  Bindings:  DB $(if ($hasDb) {'OK'} else {'--'}) | R2 $(if ($r2Name) {$r2Name} else {'off'}) | Email $(if ($hasEmail) {'on'} else {'off'}) | Admin $(if ($hasAdmin) {'on'} else {'off'})"
        } else {
            Write-Host "  Worker:    $workerName  [not deployed]"
        }
        Write-Host ''
        $deployLabel = if ($settings) {
            'Update vwcf (latest)'
        } elseif ($script:DefaultVersion) {
            "Deploy vwcf ($($script:DefaultVersion))"
        } else {
            'Deploy vwcf (latest)'
        }
        Write-Host "    1) $deployLabel"
        Write-Host '    2) Configure settings & secrets (SIGNUPS_ALLOWED, DOMAIN, ADMIN_TOKEN, SMTP...)'
        Write-Host '    3) Manage optional bindings (R2 file storage, Email Service)'
        Write-Host '    4) Custom domain setup'
        Write-Host '    5) Backup database (export D1 to SQL)'
        Write-Host '    6) Status & diagnostics'
        Write-Host '    7) Switch worker / credentials'
        Write-Host '    8) Remove vwcf'
        Write-Host '    0) Exit'
        Write-Host ''

        $choice = Read-Prompt 'Select an option' '0'
        try {
            switch ($choice) {
                '1' {
                    $menuVer = if ($settings) { 'latest' } else { $script:DefaultVersion }
                    Invoke-Deploy -Version $menuVer
                    Pause-Tui
                }
                '2' { Show-ConfigMenu }
                '3' { Show-BindingsMenu }
                '4' { Show-DomainMenu }
                '5' { Invoke-Backup; Pause-Tui }
                '6' { Invoke-Status; Pause-Tui }
                '7' {
                    $newWorker = Read-Prompt 'Worker name' $script:State.WorkerName
                    if ($newWorker) {
                        Assert-ValidWorkerName $newWorker
                        $script:State.WorkerName = $newWorker
                    }
                    if (Read-Confirm 'Re-enter Cloudflare API token / switch account?' $false) {
                        Clear-SavedConfig
                        $script:State.Token = $null
                        $script:State.AccountId = $null
                        $script:State.AccountName = $null
                        Ensure-Auth -ForcePrompt
                    } else {
                        Save-Config
                    }
                }
                '8' { Invoke-Remove; Pause-Tui }
                '0' { return }
                default { Write-Warn "Unknown choice: $choice" }
            }
        } catch {
            Write-Err "$_"
            Pause-Tui
        }
    }
}

function Show-Usage {
    Write-Host @'
vwcf - Deploy and manage Vaultwarden on Cloudflare Workers (no Node/Rust required)

Usage:
  deploy.ps1                                 Launch interactive TUI menu
  deploy.ps1 deploy [options]                First deploy or update to latest release
  deploy.ps1 update [options]                Update Worker, web vault, and D1 migrations
  deploy.ps1 status                          Show Worker status, bindings, and health
  deploy.ps1 config [subcommand]             Manage variables & secrets (or interactive menu)
  deploy.ps1 bindings [subcommand]           Manage R2 & Email Service bindings
  deploy.ps1 domain [list|add|remove]        Manage custom domains
  deploy.ps1 backup [--output file.sql]      Export D1 database to a SQL file
  deploy.ps1 remove [--delete-db] [--delete-r2]  Delete Worker (and optionally D1/R2)
  deploy.ps1 logout                          Clear saved local credentials/defaults

Global options:
  --token <token>        Cloudflare API token (prefer CLOUDFLARE_API_TOKEN env var on shared hosts)
  --account <id>         Cloudflare Account ID (or set CLOUDFLARE_ACCOUNT_ID)
  --worker <name>        Worker script name (default: vwcf)
  --db <name>            D1 database name (default: worker name)
  --yes, -y              Non-interactive mode (accept defaults / confirmations)

Deploy / update options:
  --version <vX.Y.Z>     Deploy a specific release tag (default: latest)
  --bundle <path>        Deploy from a local vwcf-v*.tar.gz bundle file
  --r2                   Enable R2 file storage binding (STORAGE)
  --no-r2                Disable R2 binding on update
  --r2-bucket <name>     Custom R2 bucket name (default: worker name)
  --email                Enable Cloudflare Email Service binding (EMAIL)
  --no-email             Disable EMAIL binding on update
  --rsa-key-file <path>  Import an existing Vaultwarden rsa_key.pem as RSA_KEY
'@
}

# --- Entrypoint & Argument Parser ---

function Invoke-VwcfMain {
    param([string[]]$ArgsList = @())
    if ($null -eq $ArgsList) { $ArgsList = @() }

    $positional = New-Object 'System.Collections.Generic.List[string]'
    $version = ''
    $bundle = ''
    $r2Opt = $null
    $r2Bucket = ''
    $emailOpt = $null
    $rsaKeyFile = ''
    $outputFile = ''
    $deleteDb = $false
    $deleteR2 = $false

    function Require-ArgValue {
        param([string]$Flag, [int]$NextIdx)
        if ($NextIdx -ge $ArgsList.Count) { throw "Missing value for $Flag" }
        return $ArgsList[$NextIdx]
    }

    for ($i = 0; $i -lt $ArgsList.Count; $i++) {
        $arg = $ArgsList[$i]
        switch ($arg) {
            '--token'        {
                $script:State.Token = (Require-ArgValue $arg (++$i)).Trim()
                Write-Warn 'Passing --token via CLI arguments may expose it in process listings; prefer CLOUDFLARE_API_TOKEN.'
            }
            '--account'      { $script:State.AccountId = Require-ArgValue $arg (++$i) }
            '--worker'       { $script:State.WorkerName = Require-ArgValue $arg (++$i) }
            '--db'           { $script:State.D1Name = Require-ArgValue $arg (++$i) }
            '--version'      { $version = Require-ArgValue $arg (++$i) }
            '--bundle'       { $bundle = Require-ArgValue $arg (++$i) }
            '--r2'           { $r2Opt = $true }
            '--no-r2'        { $r2Opt = $false }
            '--r2-bucket'    { $r2Bucket = Require-ArgValue $arg (++$i); $r2Opt = $true }
            '--email'        { $emailOpt = $true }
            '--no-email'     { $emailOpt = $false }
            '--rsa-key-file' { $rsaKeyFile = Require-ArgValue $arg (++$i) }
            '--output'       { $outputFile = Require-ArgValue $arg (++$i) }
            '-o'             { $outputFile = Require-ArgValue $arg (++$i) }
            '--delete-db'    { $deleteDb = $true }
            '--delete-r2'    { $deleteR2 = $true }
            '--yes'          { $script:State.Yes = $true }
            '-y'             { $script:State.Yes = $true }
            '--help'         { Show-Usage; return }
            '-h'             { Show-Usage; return }
            default          { $positional.Add($arg) }
        }
    }

    if ($positional.Count -eq 0) {
        Show-MainMenu
        return
    }

    $cmd = $positional[0].ToLowerInvariant()
    $rest = if ($positional.Count -gt 1) { @($positional.GetRange(1, $positional.Count - 1)) } else { @() }

    switch ($cmd) {
        'deploy'   {
            $targetVer = if ($version) { $version } else { $script:DefaultVersion }
            Invoke-Deploy -Version $targetVer -LocalBundle $bundle -EnableR2 $r2Opt -R2Bucket $r2Bucket -EnableEmail $emailOpt -RsaKeyFile $rsaKeyFile
        }
        'update'   { Invoke-Deploy -Version $version -LocalBundle $bundle -EnableR2 $r2Opt -R2Bucket $r2Bucket -EnableEmail $emailOpt -RsaKeyFile $rsaKeyFile }
        'status'   { Invoke-Status }
        'config'   { Invoke-ConfigCli -SubArgs $rest }
        'bindings' { Invoke-BindingsCli -SubArgs $rest }
        'domain'   { Invoke-DomainCli -SubArgs $rest }
        'backup'   { Invoke-Backup -OutputPath $outputFile }
        'remove'   { Invoke-Remove -DeleteDb:$deleteDb -DeleteR2:$deleteR2 }
        'logout'   { Clear-SavedConfig; Write-Ok 'Cleared saved local credentials and defaults.' }
        'help'     { Show-Usage }
        default    { throw "Unknown command: $cmd. Run with --help for usage." }
    }
}

try {
    $safeArgs = if ($null -eq $CliArgs) { @() } else { @($CliArgs | Where-Object { $null -ne $_ }) }
    Invoke-VwcfMain -ArgsList $safeArgs
} finally {
    $script:Http.Dispose()
}
