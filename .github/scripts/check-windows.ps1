# Installs and starts every Windows version of the app, as a person would.
# Meant for the throwaway machine of a GitHub build: it installs programs and writes to the user's profile.
param([Parameter(Mandatory)] [string] $Version)
$ErrorActionPreference = 'Stop'
$shots = New-Item -ItemType Directory -Force 'desktop/build/windows-check'
$profileKeys = Join-Path $env:APPDATA 'PgpApp\keys'

function Install-Msi([string] $File) {
    $log = Join-Path $shots "$([IO.Path]::GetFileNameWithoutExtension($File)).log"
    $setup = Start-Process msiexec -ArgumentList '/i', "`"$File`"", '/qn', '/l*v', "`"$log`"" -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Installing $File failed with code $($setup.ExitCode)" }
}

function Get-Installed {
    @('HKCU:', 'HKLM:') | ForEach-Object {
        Get-ItemProperty "$_\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue
    } | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'PGP App' }
}

function Test-Start([string] $Name, [string] $Program, [string[]] $Arguments, [string] $Keys) {
    $options = @{ FilePath = $Program; PassThru = $true }
    if ($Arguments) { $options.ArgumentList = $Arguments }
    $app = Start-Process @options
    for ($i = 0; $i -lt 60 -and -not (Test-Path $Keys); $i++) { Start-Sleep 1 }
    Start-Sleep 8
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $size = [Windows.Forms.SystemInformation]::VirtualScreen
    $image = New-Object Drawing.Bitmap $size.Width, $size.Height
    [Drawing.Graphics]::FromImage($image).CopyFromScreen(0, 0, 0, 0, $image.Size)
    $image.Save((Join-Path $shots "$Name.png"))
    if ($app.HasExited) { throw "$Name stopped with code $($app.ExitCode)" }
    if (-not (Test-Path $Keys)) { throw "$Name did not create its key folder $Keys" }
    $windows = Get-Process | Where-Object { $_.MainWindowTitle -like '*PGP App*' }
    if (-not $windows) { throw "$Name is running but shows no window" }
    taskkill /T /F /PID $app.Id | Out-Null
    Get-Process 'PGP App' -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 2
    Write-Host "$Name starts and uses $Keys"
}

# 1. Portable, first, while the profile is still untouched
# (the tests before this script leave a JavaFX cache)
Remove-Item (Join-Path $HOME '.openjfx') -Recurse -Force -ErrorAction SilentlyContinue
$folder = Join-Path $env:RUNNER_TEMP 'usb stick'
Expand-Archive "desktop/build/package/portable/PGP-App-$Version-portable.zip" $folder
Test-Start 'portable' "$folder\PGP App\PGP App.exe" @() "$folder\PGP App\data\keys"
foreach ($trace in (Join-Path $env:APPDATA 'PgpApp'), (Join-Path $HOME '.openjfx')) {
    if (Test-Path $trace) { throw "The portable version left $trace behind" }
}

# 2. The first published version, then an update to this one that must keep the keys
$old = Join-Path $env:RUNNER_TEMP 'PGP-App-1.0.0.msi'
Invoke-WebRequest "https://github.com/$env:GITHUB_REPOSITORY/releases/download/v1.0.0/PGP-App-1.0.0.msi" -OutFile $old
Install-Msi $old
New-Item -ItemType Directory -Force $profileKeys | Out-Null
$key = Join-Path $profileKeys 'sample.pub'
Copy-Item 'core/src/test/resources/rfc9980/A.3.2-public-key-block.asc' $key
$before = (Get-FileHash $key).Hash
Install-Msi (Get-Item 'desktop/build/package/msi/*.msi').FullName
$installed = @(Get-Installed)
if ($installed.Count -ne 1 -or $installed[0].DisplayVersion -ne $Version) {
    throw "Expected only version $Version, but found: $($installed.DisplayVersion -join ', ')"
}
$program = Get-ChildItem $env:LOCALAPPDATA, $env:ProgramFiles -Filter 'PGP App.exe' -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1
if (-not $program) { throw 'The installed program was not found' }
Test-Start 'installed' $program.FullName @() $profileKeys

# 3. The Java version
Test-Start 'java' "$env:JAVA_HOME\bin\java.exe" @('-jar', "desktop/build/java-app/PGP-App-$Version.jar") $profileKeys
if ((Get-FileHash $key).Hash -ne $before) { throw 'The stored key was changed' }
Write-Host 'All Windows versions start, and the update kept the stored key.'
