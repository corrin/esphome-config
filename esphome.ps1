<#
Build and flash an ESPHome device from this folder, using ESPHome in WSL.

  .\esphome.ps1 butchers_block_blaster            compile + flash over Wi-Fi
  .\esphome.ps1 butchers_block_blaster compile    compile only
  .\esphome.ps1 butchers_block_blaster logs       stream the device's logs
  .\esphome.ps1 butchers_block_blaster -Update    upgrade ESPHome first

The device address is the `# host:` line in the YAML; each device's
name_add_mac_suffix hides it from ESPHome's own lookup.
Builds run in ~/esphome-build inside WSL: compiling on /mnt/c is several times
slower, and the toolchain cache lives in WSL's ~/.cache/esphome.
#>
param(
    [Parameter(Mandatory)][string]$Device,
    [ValidateSet('run', 'compile', 'logs')][string]$Action = 'run',
    [switch]$Update
)
$ErrorActionPreference = 'Stop'

$yaml = Join-Path $PSScriptRoot "$Device.yaml"
if (-not (Test-Path $yaml)) { throw "No $Device.yaml in $PSScriptRoot" }
$hostLine = Select-String -Path $yaml -Pattern '^# host:\s*(\S+)' | Select-Object -First 1
if (-not $hostLine) { throw "$Device.yaml has no '# host: <name>' line" }
$deviceHost = $hostLine.Matches[0].Groups[1].Value

# secrets.yaml is generated: the values live only in the house's one secrets
# file, under "esphome". JSON is valid YAML; no BOM, which ESPHome rejects.
$secrets = Join-Path $PSScriptRoot '..\..\Documents\Home Assistant\secrets.local.json'
$esp = (Get-Content $secrets -Raw | ConvertFrom-Json).esphome
if (-not $esp) { throw "$secrets has no esphome section" }
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'secrets.yaml'), ($esp | ConvertTo-Json -Compress),
    (New-Object Text.UTF8Encoding $false))

$src = (wsl wslpath -a ($PSScriptRoot -replace '\\', '/')).Trim()
$upgrade = if ($Update) { 'yes' } else { '' }
$esphomeArgs = switch ($Action) {
    'run'     { "run $Device.yaml --no-logs --device $deviceHost" }
    'compile' { "compile $Device.yaml" }
    'logs'    { "logs $Device.yaml --device $deviceHost" }
}

$script = @"
set -e
venv=~/esphome-venv
if [ ! -x `$venv/bin/esphome ] || [ -n '$upgrade' ]; then
  [ -d `$venv ] || python3 -m venv `$venv
  `$venv/bin/pip install -q -U esphome aioesphomeapi
fi
mkdir -p ~/esphome-build
if [ '$Device' = 'spare_bedroom_sense' ]; then
  export ESPHOME_BUILD_PATH="`$HOME/esphome-build"
  cd '$src'
else
  cp '$src/$Device.yaml' ~/esphome-build/
  if [ -d '$src/components' ]; then cp -r '$src/components' ~/esphome-build/; fi
  cd ~/esphome-build
fi
`$venv/bin/esphome version
`$venv/bin/esphome $esphomeArgs
"@
# ESPHome logs to stderr; under 'Stop', PowerShell 5.1 aborts on its first line.
$ErrorActionPreference = 'Continue'
# --exec, not --: `wsl --` passes the line through a shell that expands $venv first.
wsl --exec bash -lc ($script -replace "`r", '')
if ($LASTEXITCODE -ne 0) { throw "esphome $Action failed (exit $LASTEXITCODE)" }
