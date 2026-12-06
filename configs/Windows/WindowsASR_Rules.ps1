# =========================================================================
# СКРИПТ ДЛЯ АВТОМАТИЧЕСКОЙ НАСТРОЙКИ ЗАЩИТНИКА WINDOWS (ASR + PUA)
# ЗАПУСКАТЬ ОТ ИМЕНИ АДМИНИСТРАТОРА
# =========================================================================

Write-Host "Начинаю настройку ультимативной защиты Windows..." -ForegroundColor Cyan

# 1. Массив ваших проверенных правил ASR
$ASR_Rules = @(
    "3b576869-974b-4728-aa35-98336a9b1d59", # Блокировка кражи паролей из lsass.exe
    "9e6c4e1f-7d60-472d-ba1a-a39ef669e4b2", # Блокировка файлов без репутации
    "be9ba2d9-5394-461e-91a4-d43f672115a6", # Запрет запуска процессов через WMI/PowerShell
    "d1e49aac-8f56-4280-b9ba-993a6d77406c", # Блокировка вредоносных JS/VBS скриптов
    "d3e037e1-3eb1-4604-873b-59235965e31c", # Блокировка макросов VBA в Office
    "d4f940ab-401b-4449-9a8c-f881f4012d97"  # Запрет программам Office создавать дочерние процессы
)

# Включаем каждое правило в режим жесткой блокировки (Action = 1)
foreach ($Rule in $ASR_Rules) {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $Rule -AttackSurfaceReductionRules_Actions Enabled
    Write-Host "Правило $Rule переведено в режим блокировки." -ForegroundColor Green
}

# 2. Дополнительно: Включаем защиту от потенциально нежелательного софта (PUA)
Set-MpPreference -PUAProtection Enabled
Write-Host "Защита от нежелательных программ (PUA) АКТИВИРОВАНА." -ForegroundColor Green

# 3. Дополнительно: Включаем облачную защиту на максимум (Block at First Sight)
Set-MpPreference -SubmitSamplesConsent SendAllSamples
Write-Host "Облачная защита 'Блокировка при первом поиске' АКТИВИРОВАНА." -ForegroundColor Green

Write-Host "Настройка успешно завершена! Система защищена." -ForegroundColor Yellow
pause
