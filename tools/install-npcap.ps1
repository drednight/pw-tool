<#
  PWtool — установка Npcap и подготовка wpcap.dll рядом с программой.

  Что делает:
    1. Проверяет, установлен ли Npcap (ищет wpcap.dll в System32\Npcap и System32).
    2. Если нет — скачивает установщик с npcap.com и запускает его
       (в режиме /S, если указан ключ -Silent; тихий режим есть только в Npcap OEM).
       Ключ /winpcap_mode=yes включает «WinPcap API compatible mode».
    3. Копирует wpcap.dll и Packet.dll в папку программы — чтобы DLL
       всегда находились рядом с pwtool.exe и не зависели от PATH.
    4. Проверяет, что DLL грузится, и печатает версию.

  Запуск:
    powershell -ExecutionPolicy Bypass -File tools\install-npcap.ps1
    powershell -ExecutionPolicy Bypass -File tools\install-npcap.ps1 -Silent
#>
param(
    # Тихая установка (только для Npcap OEM).
    [switch]$Silent,
    # Не скачивать установщик, только скопировать DLL, если Npcap уже стоит.
    [switch]$NoDownload,
    # Только скопировать библиотеки из уже установленного Npcap.
    # Ничего не скачивать и не устанавливать.
    [switch]$CopyOnly,
    # Версия установщика Npcap.
    [string]$Version = "1.90"
)

$ErrorActionPreference = 'Stop'
$appDir = Split-Path -Parent $PSScriptRoot
$sys32 = Join-Path $env:WINDIR 'System32'
$npcapDir = Join-Path $sys32 'Npcap'
$targetDlls = @('wpcap.dll', 'Packet.dll')

function Info($m) { Write-Host $m -ForegroundColor Cyan }
function Ok($m) { Write-Host $m -ForegroundColor Green }
function Warn($m) { Write-Host $m -ForegroundColor Yellow }
function Err($m) { Write-Host $m -ForegroundColor Red }

function Find-Wpcap {
    $candidates = @(
        (Join-Path $npcapDir 'wpcap.dll'),
        (Join-Path $sys32 'wpcap.dll'),
        (Join-Path $appDir 'wpcap.dll')
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

Write-Host ''
Write-Host '  PWtool — установка Npcap и wpcap.dll' -ForegroundColor White
Write-Host "  папка программы: $appDir"
Write-Host ''

# --- 1. Npcap уже установлен? -------------------------------------------------
$src = Find-Wpcap
if ($src) {
    Ok "Npcap найден: $src"
} elseif ($CopyOnly) {
    Err 'Npcap не установлен — копировать нечего. Поставьте Npcap с https://npcap.com/'
    exit 1
} else {
    Warn 'Npcap не найден — будем ставить.'
    if ($NoDownload) {
        Err 'Установщик не скачивается (ключ -NoDownload). Скачайте npcap.com вручную.'
        exit 1
    }
    $urls = @(
        "https://npcap.com/dist/npcap-$Version.exe",
        'https://npcap.com/dist/npcap-latest.exe'
    )
    $exe = Join-Path $env:TEMP "npcap-$Version.exe"
    $got = $false
    foreach ($u in $urls) {
        Info "Скачиваем $u"
        try {
            Invoke-WebRequest -Uri $u -OutFile $exe -UseBasicParsing -ErrorAction Stop
            $got = $true
            break
        } catch {
            Warn "не получилось: $($_.Exception.Message)"
        }
    }
    if (-not $got) {
        Err 'Не удалось скачать установщик. Скачайте его с https://npcap.com вручную и запустите.'
        exit 1
    }
    $arguments = @()
    if ($Silent) {
        Info 'Тихая установка (/S).'
        $arguments += '/S'
    } else {
        Info 'Откроется установщик Npcap: нажмите Next -> Install.'
        Info 'Опцию «Install Npcap in WinPcap API-compatible Mode» не снимайте (по умолчанию включена).'
    }
    $arguments += '/winpcap_mode=yes'
    $arguments += '/admin_only=no'
    try {
        $p = Start-Process -FilePath $exe -ArgumentList $arguments -Verb RunAs -Wait -PassThru
        Info "Код установщика: $($p.ExitCode)"
    } catch {
        Err "Не удалось запустить установщик: $($_.Exception.Message)"
        exit 1
    }
    $src = Find-Wpcap
    if (-not $src) {
        Err 'После установки wpcap.dll всё ещё не найден. Перезапустите скрипт с правами администратора.'
        exit 1
    }
    Ok "Npcap установлен: $src"
}

# --- 2. Копируем DLL рядом с программой ---------------------------------------
# Куда кладём: в папку программы и, если есть, в папки сборки cargo —
# тогда и `cargo run` из VS Code найдёт библиотеку рядом с .exe.
$targets = @($appDir)
foreach ($rel in @('rust\target\debug', 'rust\target\release')) {
    $p = Join-Path $appDir $rel
    if (Test-Path $p) { $targets += $p }
}

foreach ($d in $targetDlls) {
    $from = Join-Path (Split-Path -Parent $src) $d
    if (-not (Test-Path $from)) { $from = Join-Path $npcapDir $d }
    if (-not (Test-Path $from)) { $from = Join-Path $sys32 $d }
    if (-not (Test-Path $from)) {
        Warn "$d не найден — пропускаю"
        continue
    }
    foreach ($t in $targets) {
        Copy-Item -Path $from -Destination (Join-Path $t $d) -Force
        Ok "скопирован $d -> $t"
    }
}

# --- 3. Проверка: грузится ли DLL и какая версия -------------------------------
# .NET ищет DLL в текущей папке и в PATH, поэтому добавляем папку программы.
$env:PATH = "$appDir;$env:PATH"

$ver = 'неизвестно'
try {
    if (-not ('PcapCheck' -as [type])) {
        $code = @'
using System;
using System.Runtime.InteropServices;
public static class PcapCheck {
    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr pcap_version();
    public static string Version() {
        IntPtr p = pcap_version();
        return p == IntPtr.Zero ? "" : Marshal.PtrToStringAnsi(p);
    }
}
'@
        Add-Type -TypeDefinition $code -ErrorAction Stop
    }
    $ver = [PcapCheck]::Version()
    if ($ver) {
        Ok "wpcap.dll загружается: $ver"
    } else {
        Warn "wpcap.dll загрузилась, но версия не определилась"
    }
} catch {
    Warn "Проверить версию не удалось: $($_.Exception.Message)"
    Err "Если программа не видит адаптеры, запустите pwtool.exe от имени администратора."
}

Write-Host ''
Ok 'Готово. Теперь PWtool найдёт wpcap.dll рядом с программой.'
Write-Host '  Если адаптеры не видны — запустите pwtool.exe от имени администратора.'
Write-Host '  DLL лежат только на вашем компьютере и в git не попадают:'
Write-Host '  лицензия Npcap запрещает их распространять.'
Write-Host ''
