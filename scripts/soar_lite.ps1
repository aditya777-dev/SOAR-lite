<#
.SYNOPSIS
    SOAR Lite PowerShell wrapper
.DESCRIPTION
    Convenience wrapper for running soar-lite commands on Windows.
.EXAMPLE
    .\scripts\soar_lite.ps1 parse C:\logs\auth.log
    .\scripts\soar_lite.ps1 run C:\logs\access.log --output-json report.json
#>
param(
    [Parameter(Position=0, Mandatory=$true)]
    [ValidateSet("parse","enrich","run","providers")]
    [string]$Command,

    [Parameter(Position=1, ValueFromRemainingArguments=$true)]
    [string[]]$Args
)

$ScriptDir = Split-Path -Parent $PSScriptRoot
Push-Location $ScriptDir

try {
    # Ensure .env exists
    if (-not (Test-Path ".env")) {
        Write-Warning ".env file not found. Copying from .env.example ..."
        if (Test-Path ".env.example") {
            Copy-Item ".env.example" ".env"
            Write-Host "Edit .env and add your API keys before enrichment." -ForegroundColor Yellow
        }
    }

    # Check Python
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) {
        $python = Get-Command python3 -ErrorAction SilentlyContinue
    }
    if (-not $python) {
        Write-Error "Python not found. Please install Python 3.8+."
        exit 1
    }

    # Run
    & $python.Source main.py $Command @Args
    $ExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}

exit $ExitCode
