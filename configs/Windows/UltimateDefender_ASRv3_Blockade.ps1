#requires -Version 5.1
<#
Ultimate Defender ASR v3
- No certificate creation, code signing, Trusted Root/TrustedPublisher changes, or context-menu entries.
- Creates a timestamped backup of current ASR configuration before changing anything.
- Applies all 18 selected ASR rules in Block mode.
- Replaces existing modes only for these 18 managed rule IDs; unrelated ASR rules are preserved.
- Creates a timestamped backup of the previous modes for these managed rules.
- Run in elevated Windows PowerShell 5.1 or PowerShell 7 on Windows 10/11.
#>

[CmdletBinding()]
param(
    [switch]$Restore,
    [string]$BackupPath
)

$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    throw 'Запусти Windows PowerShell от имени администратора.'
}

if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
    throw 'Командлеты Defender недоступны. Проверь, что Microsoft Defender Antivirus установлен и доступен.'
}

# Официальные GUID Microsoft Defender ASR.
# Mode: 1 = Block. All 18 selected rules are intentionally enforced.
$Rules = @(
    [pscustomobject]@{ Id='56a863a9-875e-4185-98a7-b882c64b5ce5'; Name='Block abuse of exploited vulnerable signed drivers'; Mode=1; Tier='Standard' }
    [pscustomobject]@{ Id='9e6c4e1f-7d60-472d-ba1a-a39ef669e4b2'; Name='Block credential stealing from LSASS'; Mode=1; Tier='Standard' }
    [pscustomobject]@{ Id='e6db77e5-3df2-4cf1-b95a-636979351e5b'; Name='Block persistence through WMI event subscription'; Mode=1; Tier='Standard' }

    [pscustomobject]@{ Id='3b576869-a4ec-4529-8536-b80a7769e899'; Name='Block Office applications from creating executable content'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='d4f940ab-401b-4efc-aadc-ad5f3c50688a'; Name='Block Office applications from creating child processes'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Name='Block Office applications from injecting code'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'; Name='Block Win32 API calls from Office macros'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='26190899-1602-49e8-8b27-eb1d0a1ce869'; Name='Block Office communication applications from creating child processes'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Name='Block executable content from email and webmail'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Name='Block Adobe Reader from creating child processes'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Name='Block execution of potentially obfuscated scripts'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='d3e037e1-3eb8-44c8-a917-57927947596d'; Name='Block JavaScript or VBScript from launching downloaded executable content'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'; Name='Block use of copied or impersonated system tools'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='33ddedf1-c6e0-47cb-833e-de6133960387'; Name='Block rebooting machine in Safe Mode'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='d1e49aac-8f56-4280-b9ba-993a6d77406c'; Name='Block process creations originating from PSExec and WMI'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'; Name='Block untrusted and unsigned processes running from USB'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='c1db55ab-c21a-4637-bb3f-a12568109d35'; Name='Use advanced protection against ransomware'; Mode=1; Tier='Block' }
    [pscustomobject]@{ Id='01443614-cd74-433a-b99e-2ecdc07bfc25'; Name='Block executable files unless prevalence, age, or trusted-list criteria are met'; Mode=1; Tier='Block' }
)

$BackupRoot = Join-Path $env:ProgramData 'UltimateDefenderASR\Backups'
New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null

if ($Restore) {
    if (-not $BackupPath) {
        throw 'Для отката укажи -Restore -BackupPath "полный_путь_к_json_резервной_копии".'
    }
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) {
        throw "Файл резервной копии не найден: $BackupPath"
    }

    $backup = Get-Content -LiteralPath $BackupPath -Raw | ConvertFrom-Json
    # Remove the 18 rules managed by this script, then put back only their
    # pre-run values. Unrelated ASR rules are left untouched.
    $managedIds = @(
        '56a863a9-875e-4185-98a7-b882c64b5ce5','9e6c4e1f-7d60-472d-ba1a-a39ef669e4b2',
        'e6db77e5-3df2-4cf1-b95a-636979351e5b','3b576869-a4ec-4529-8536-b80a7769e899',
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a','75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84',
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','26190899-1602-49e8-8b27-eb1d0a1ce869',
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550','7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c',
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc','d3e037e1-3eb8-44c8-a917-57927947596d',
        'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb','33ddedf1-c6e0-47cb-833e-de6133960387',
        'd1e49aac-8f56-4280-b9ba-993a6d77406c','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4',
        'c1db55ab-c21a-4637-bb3f-a12568109d35','01443614-cd74-433a-b99e-2ecdc07bfc25'
    )
    try {
        Remove-MpPreference -AttackSurfaceReductionRules_Ids $managedIds
    } catch {
        Write-Warning "Не удалось очистить часть управляемых правил перед восстановлением: $($_.Exception.Message)"
    }
    foreach ($entry in $backup.Rules) {
        if ($entry.Id -notin $managedIds) { continue }
        $mode = [int]$entry.Action
        if ($mode -notin @(0,1,2,5,6)) { continue }
        try {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $entry.Id -AttackSurfaceReductionRules_Actions $mode
            Write-Host "[RESTORED] $($entry.Id) -> $mode" -ForegroundColor Green
        } catch {
            Write-Warning "Не удалось восстановить $($entry.Id): $($_.Exception.Message)"
        }
    }
    Write-Host 'Откат сохранённых ASR-значений завершён. Проверь итог через Get-MpPreference.' -ForegroundColor Cyan
    return
}

# Capture current ASR state so previous per-rule settings can be restored.
$current = Get-MpPreference
$currentRules = @()
for ($i = 0; $i -lt [Math]::Min($current.AttackSurfaceReductionRules_Ids.Count, $current.AttackSurfaceReductionRules_Actions.Count); $i++) {
    $currentRules += [pscustomobject]@{
        Id = [string]$current.AttackSurfaceReductionRules_Ids[$i]
        Action = [int]$current.AttackSurfaceReductionRules_Actions[$i]
    }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupFile = Join-Path $BackupRoot "ASR-before-$stamp.json"
[pscustomobject]@{
    Created = (Get-Date).ToString('o')
    Computer = $env:COMPUTERNAME
    Rules = $currentRules
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $backupFile -Encoding UTF8

Write-Host "Резервная копия текущих ASR-настроек: $backupFile" -ForegroundColor Cyan
Write-Host 'Настройка ASR: все 18 выбранных правил = Block.' -ForegroundColor Cyan

$failed = @()
foreach ($rule in $Rules) {
    try {
        # Remove any pre-existing mode for this managed GUID first, so an old
        # Audit/Off/Warn entry cannot remain alongside the requested Block mode.
        try {
            Remove-MpPreference -AttackSurfaceReductionRules_Ids $rule.Id -ErrorAction SilentlyContinue
        } catch {
            # The rule may not have been configured yet; continue to add it.
        }
        Add-MpPreference -AttackSurfaceReductionRules_Ids $rule.Id -AttackSurfaceReductionRules_Actions 1
        Write-Host ("[BLOCK] {0} ({1})" -f $rule.Name, $rule.Id) -ForegroundColor Green
    } catch {
        $failed += [pscustomobject]@{ Id=$rule.Id; Name=$rule.Name; Error=$_.Exception.Message }
        Write-Warning "Ошибка для $($rule.Id): $($_.Exception.Message)"
    }
}

Write-Host "`nДополнительные параметры Microsoft Defender..." -ForegroundColor Cyan
$DefenderSettings = @(
    @{ Name='PUAProtection'; Value='Enabled'; Apply={ Set-MpPreference -PUAProtection Enabled } }
    @{ Name='EnableNetworkProtection'; Value='Enabled'; Apply={ Set-MpPreference -EnableNetworkProtection Enabled } }
    @{ Name='CloudBlockLevel'; Value='High'; Apply={ Set-MpPreference -CloudBlockLevel High } }
    # SendSafeSamples avoids the original script's SendAllSamples setting.
    @{ Name='SubmitSamplesConsent'; Value='SendSafeSamples'; Apply={ Set-MpPreference -SubmitSamplesConsent SendSafeSamples } }
)

foreach ($setting in $DefenderSettings) {
    try {
        & $setting.Apply
        Write-Host "[OK] $($setting.Name) = $($setting.Value)" -ForegroundColor Green
    } catch {
        Write-Warning "Не удалось установить $($setting.Name): $($_.Exception.Message)"
    }
}

# Verify the final state reported by Defender.
$final = Get-MpPreference
$verification = @()
for ($i = 0; $i -lt [Math]::Min($final.AttackSurfaceReductionRules_Ids.Count, $final.AttackSurfaceReductionRules_Actions.Count); $i++) {
    $verification += [pscustomobject]@{
        Id = [string]$final.AttackSurfaceReductionRules_Ids[$i]
        Action = [int]$final.AttackSurfaceReductionRules_Actions[$i]
    }
}

Write-Host "`nИтоговая проверка выбранных правил:" -ForegroundColor Cyan
foreach ($rule in $Rules) {
    $actual = $verification | Where-Object { $_.Id -eq $rule.Id } | Select-Object -Last 1
    if ($null -eq $actual) {
        Write-Host "[MISSING] $($rule.Id) — $($rule.Name)" -ForegroundColor Red
    } elseif ($actual.Action -ne $rule.Mode) {
        Write-Host "[MISMATCH] $($rule.Id): ожидалось $($rule.Mode), получено $($actual.Action)" -ForegroundColor Yellow
    } else {
        Write-Host "[VERIFIED] $($rule.Id) = $($actual.Action)" -ForegroundColor Green
    }
}

if ($failed.Count -gt 0) {
    $failedPath = Join-Path $BackupRoot "Errors-$stamp.csv"
    $failed | Export-Csv -LiteralPath $failedPath -NoTypeInformation -Encoding UTF8
    Write-Warning "$($failed.Count) правил завершились ошибкой. Отчёт: $failedPath"
}

Write-Host "`nГотово. Все 18 выбранных правил настроены на Block (если проверка подтвердила их применение)." -ForegroundColor Cyan
Write-Host "ВНИМАНИЕ: это жёсткий профиль. Новые/редкие EXE, неподписанные программы с USB, Office-макросы, скрипты, WMI и PSExec могут быть заблокированы." -ForegroundColor Yellow
Write-Host "Если приложение перестало работать, сначала найди конкретное событие ASR и GUID правила; не отключай защиту целиком." -ForegroundColor Yellow
Write-Host "Резервная копия: $backupFile" -ForegroundColor Cyan
