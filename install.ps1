# LeakTrap one-command installer for Windows.
#
#   Open PowerShell and paste:
#   irm https://raw.githubusercontent.com/wardust007/leaktrap/main/install.ps1 | iex
#
# What it does:
#   1. Finds Python 3.10+ (installs it for you with winget if it is missing).
#   2. Downloads the latest LeakTrap into your user folder (C:\Users\<you>\LeakTrap).
#   3. Puts a LeakTrap icon on your Desktop and in the Start menu.
#   4. Opens the LeakTrap dashboard in your browser.
# Run the same command again any time to update. Your reports in LeakTrap\results are kept.

function Install-LeakTrap {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

    function Say([string]$msg, [string]$color = 'Cyan') { Write-Host "  $msg" -ForegroundColor $color }

    function Find-Python {
        foreach ($name in @('py', 'python', 'python3')) {
            if (-not (Get-Command $name -ErrorAction SilentlyContinue)) { continue }
            $pre = @()
            if ($name -eq 'py') { $pre = @('-3') }
            try {
                $out = & $name @pre -c "import sys;print('%d.%d' % sys.version_info[:2]);print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $out -and $out.Count -ge 2) {
                    if ([version]$out[0].Trim() -ge [version]'3.10') { return $out[1].Trim() }
                }
            } catch {}
        }
        return $null
    }

    Write-Host ''
    Say 'LeakTrap installer' 'Magenta'
    Say 'Catch AI models leaking secrets.' 'DarkGray'
    Write-Host ''

    # 1. Python
    $python = Find-Python
    if (-not $python) {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            Say 'Python was not found. Installing Python 3.12 (one time only, about a minute)...'
            winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements | Out-Host
            $env:Path = [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + [Environment]::GetEnvironmentVariable('Path', 'Machine')
            $python = Find-Python
        }
        if (-not $python) {
            Say 'Could not find or install Python 3.10+.' 'Yellow'
            Say 'Install it from python.org (tick "Add python.exe to PATH"), then paste the same command again.' 'Yellow'
            Start-Process 'https://www.python.org/downloads/'
            return
        }
    }
    Say "Python found: $python" 'Green'

    # 2. Download LeakTrap
    $dest = Join-Path $env:USERPROFILE 'LeakTrap'
    $tmp = Join-Path $env:TEMP ('leaktrap-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        Say 'Downloading the latest LeakTrap...'
        $zip = Join-Path $tmp 'leaktrap.zip'
        Invoke-WebRequest -Uri 'https://github.com/wardust007/leaktrap/archive/refs/heads/main.zip' -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        $src = Get-ChildItem -Path $tmp -Directory | Select-Object -First 1
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Remove-Item -Path (Join-Path $dest 'leaktrap') -Recurse -Force -ErrorAction SilentlyContinue
        robocopy $src.FullName $dest /E /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "Copying files failed (robocopy code $LASTEXITCODE)." }
    } finally {
        Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
    Say "Installed to $dest" 'Green'

    # 3. Desktop and Start menu icons
    $shell = New-Object -ComObject WScript.Shell
    $places = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))
    foreach ($dir in $places) {
        if (-not $dir) { continue }
        $link = $shell.CreateShortcut((Join-Path $dir 'LeakTrap.lnk'))
        $link.TargetPath = $python
        $link.Arguments = '-m leaktrap ui'
        $link.WorkingDirectory = $dest
        $link.IconLocation = (Join-Path $dest 'assets\leaktrap.ico')
        $link.WindowStyle = 7
        $link.Description = 'LeakTrap: test AI models for prompt injection'
        $link.Save()
    }
    Say 'Added the LeakTrap icon to your Desktop and Start menu.' 'Green'

    # 4. Launch
    Write-Host ''
    Say 'Opening the LeakTrap dashboard in your browser...' 'Magenta'
    Say 'Next time, just double-click the LeakTrap icon on your Desktop.' 'Magenta'
    Say 'LeakTrap runs in a small window on your taskbar. Close that window to stop it.' 'DarkGray'
    Write-Host ''
    Start-Process -FilePath $python -ArgumentList '-m', 'leaktrap', 'ui' -WorkingDirectory $dest -WindowStyle Minimized
}

Install-LeakTrap
