#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeDiscovery {
    # The manifest declares Microsoft.Graph.Authentication as a required module, and the
    # CI unit job does not install it. Without it the import fails before the module's own
    # language mode check runs, so there is nothing meaningful to assert.
    $script:GraphAuthAvailable = [bool](Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)
}

BeforeAll {
    $script:ManifestPath = (Resolve-Path (Join-Path $PSScriptRoot '../../Module/IntuneAssignmentChecker/IntuneAssignmentChecker.psd1')).Path
    $script:PwshPath = (Get-Process -Id $PID).Path

    function Invoke-ChildPwsh {
        param([Parameter(Mandatory)][string]$ScriptText)

        $scriptFile = Join-Path $TestDrive ("child-{0}.ps1" -f [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $scriptFile -Value $ScriptText -Encoding utf8
        $env:IAC_TEST_MANIFEST = $script:ManifestPath
        try {
            $output = & $script:PwshPath -NoProfile -NonInteractive -File $scriptFile 2>&1 | Out-String
        }
        finally {
            Remove-Item Env:\IAC_TEST_MANIFEST -ErrorAction SilentlyContinue
        }
        [PSCustomObject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    }
}

Describe 'ConstrainedLanguage mode detection (issue #148)' {
    It 'fails Import-Module with a clear FullLanguage message when the session is constrained' -Skip:(-not $script:GraphAuthAvailable) {
        # Load the dependency in FullLanguage first, then flip the session to ConstrainedLanguage
        # (the in-session switch, equivalent to what App Control enforces for untrusted code).
        $result = Invoke-ChildPwsh -ScriptText @'
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Authentication
$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'
try {
    Import-Module $env:IAC_TEST_MANIFEST -Force
    'IMPORT_SUCCEEDED'
}
catch {
    'IMPORT_FAILED: ' + $_.Exception.Message
}
'@

        $result.Output | Should -Not -Match 'IMPORT_SUCCEEDED'
        $result.Output | Should -Match 'IMPORT_FAILED'
        $result.Output | Should -Match 'requires PowerShell FullLanguage mode'
        $result.Output | Should -Match 'ConstrainedLanguage'
        $result.Output | Should -Match '#constrained-language-mode'
    }

    It 'still imports in FullLanguage mode' -Skip:(-not $script:GraphAuthAvailable) {
        $result = Invoke-ChildPwsh -ScriptText @'
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Authentication
Import-Module $env:IAC_TEST_MANIFEST -Force
'IMPORT_SUCCEEDED ' + (Get-Command -Module IntuneAssignmentChecker).Count
'@

        $result.ExitCode | Should -Be 0
        $result.Output | Should -Match 'IMPORT_SUCCEEDED \d+'
    }
}
