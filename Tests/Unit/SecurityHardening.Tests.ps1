#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $script:repoRoot = Join-Path $PSScriptRoot '../..'
    $moduleRoot = Join-Path $script:repoRoot 'Module/IntuneAssignmentChecker'
    $modulePrivate = Join-Path $moduleRoot 'Private'

    . (Join-Path $modulePrivate 'ConvertTo-IACCsvSafeValue.ps1')
    . (Join-Path $modulePrivate 'ConvertTo-IACConsoleSafeText.ps1')
    . (Join-Path $modulePrivate 'Export-PolicyData.ps1')
    . (Join-Path $modulePrivate 'Export-ResultsIfRequested.ps1')
    . (Join-Path $modulePrivate 'Get-DeviceInfo.ps1')
    . (Join-Path $modulePrivate 'Get-AssignmentFailures.ps1')
    . (Join-Path $modulePrivate 'Get-IntentTemplateFamilyLookup.ps1')
    . (Join-Path $modulePrivate 'Add-IntentTemplateFamilyInfo.ps1')
    . (Join-Path $moduleRoot 'html-export.ps1')

    $script:GraphEndpoint = 'https://graph.test'
    $script:htmlExportText = Get-Content -LiteralPath (Join-Path $moduleRoot 'html-export.ps1') -Raw
    $script:psm1Text = Get-Content -LiteralPath (Join-Path $moduleRoot 'IntuneAssignmentChecker.psm1') -Raw

    function Get-IntuneEntities { param([string]$EntityType, [switch]$Quiet) @() }
    function Invoke-IACGraphRequest { param($Uri, $Method, $Body) @{ value = @() } }
}

Describe 'Spreadsheet formula neutralization' {
    BeforeAll {
        $script:dangerous = @(
            '=cmd', '+1', '-1', '@x', "`tx", "`rx", "`nx",
            ([string][char]0xFF1D + 'x'), ([string][char]0xFF0B + 'x'),
            ([string][char]0xFF0D + 'x'), ([string][char]0xFF20 + 'x')
        )
    }

    It 'prefixes every dangerous leading character in both helpers' {
        foreach ($value in $script:dangerous) {
            ConvertTo-IACCsvSafeValue $value | Should -BeExactly "'$value"
            ConvertTo-IntuneCsvSafeValue $value | Should -BeExactly "'$value"
        }
    }

    It 'leaves ordinary text and null handling unchanged' {
        ConvertTo-IACCsvSafeValue 'Baseline' | Should -BeExactly 'Baseline'
        ConvertTo-IACCsvSafeValue $null | Should -BeNullOrEmpty
        ConvertTo-IntuneCsvSafeValue $null | Should -BeExactly ''
    }

    It 'neutralizes Export-PolicyData CSV output without mutating the caller objects' {
        Mock Write-Host {}
        $rows = [System.Collections.ArrayList]::new()
        foreach ($value in $script:dangerous) {
            [void]$rows.Add([PSCustomObject]@{ Name = $value; Other = 'ok' })
        }
        $path = Join-Path $TestDrive 'export.csv'

        Export-PolicyData -ExportData $rows -FilePath $path

        $imported = @(Import-Csv -Path $path)
        $imported | Should -HaveCount $script:dangerous.Count
        for ($i = 0; $i -lt $script:dangerous.Count; $i++) {
            $imported[$i].Name | Should -BeExactly "'$($script:dangerous[$i])"
            $imported[$i].Other | Should -BeExactly 'ok'
            $rows[$i].Name | Should -BeExactly $script:dangerous[$i]
        }
    }

    It 'emits the escapeExcelFormulae option for the Excel and CSV browser buttons' {
        $script:htmlExportText | Should -Match "\{ extend: 'excelHtml5', escapeExcelFormulae: true \}"
        $script:htmlExportText | Should -Match "\{ extend: 'csvHtml5', escapeExcelFormulae: true \}"
    }
}

Describe 'Empty CSV exports' {
    BeforeEach {
        Mock Write-Host {}
        $rows = [System.Collections.ArrayList]::new()
        $path = Join-Path $TestDrive 'empty.csv'
    }

    It 'skips exporting an empty result without creating a file' {
        { Export-PolicyData -ExportData $rows -FilePath $path } | Should -Not -Throw

        Test-Path -LiteralPath $path | Should -BeFalse
        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { $Object -eq 'No results to export.' }
    }

    It 'accepts an empty result through an explicit CSV export request' {
        { Export-ResultsIfRequested -ExportData $rows -ExportToCSV -CustomExportPath $path } | Should -Not -Throw

        Test-Path -LiteralPath $path | Should -BeFalse
    }
}

Describe 'OData name filters' {
    It 'URL-encodes the device displayName filter' {
        Mock Invoke-IACGraphRequest { @{ value = @() } }
        $name = "A&B#C+D'E"

        Get-DeviceInfo -DeviceName $name | Out-Null

        $expected = [uri]::EscapeDataString("displayName eq 'A&B#C+D''E'")
        Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter { $Uri -like "*/beta/devices?`$filter=$expected&`$select=*" }
    }
}

Describe 'ConvertTo-IACConsoleSafeText' {
    It 'replaces ESC, CR, LF and C1 controls and keeps normal text' {
        $text = "a$([char]27)[31mb`r`nc$([char]0x9B)d"
        ConvertTo-IACConsoleSafeText $text | Should -BeExactly 'a?[31mb??c?d'
        ConvertTo-IACConsoleSafeText 'Contoso Baseline (1)' | Should -BeExactly 'Contoso Baseline (1)'
        ConvertTo-IACConsoleSafeText $null | Should -BeNullOrEmpty
    }
}

Describe 'Get-AssignmentFailures paging' {
    It 'stops at the page limit when every page is full' {
        Mock Write-Host {}
        Mock Write-Warning {}
        Mock Get-IntuneEntities {
            if ($EntityType -eq 'deviceConfigurations') { return @([PSCustomObject]@{ id = 'cfg-1'; displayName = 'Config' }) }
            @()
        }
        Mock Invoke-IACGraphRequest {
            @{ values = @(1..50 | ForEach-Object { , @('device', 'upn', 'ok', 'time') }) }
        }

        Get-AssignmentFailures | Out-Null

        Should -Invoke Invoke-IACGraphRequest -Exactly 1000 -ParameterFilter { $Method -eq 'POST' }
        Should -Invoke Write-Warning -Exactly 1
    }
}

Describe 'Intent template subtype mapping' {
    It "maps Graph's endpointDetectionReponse subtype to the EDR family" {
        $match = [regex]::Match($script:psm1Text, '(?s)\$script:IntentTemplateSubtypeToFamily = @\{.*?\n\}')
        $match.Success | Should -BeTrue
        . ([scriptblock]::Create($match.Value))
        $script:TemplateIdToFamilyCache = $null
        Mock Get-IntuneEntities { @([PSCustomObject]@{ id = 'tmpl-edr'; templateSubtype = 'endpointDetectionReponse' }) }
        $intent = [PSCustomObject]@{ id = 'intent-1'; templateId = 'tmpl-edr' }

        Add-IntentTemplateFamilyInfo -IntentPolicies @($intent)

        $intent.templateReference.templateFamily | Should -BeExactly 'endpointSecurityEndpointDetectionAndResponse'
    }
}

Describe 'External report asset integrity' {
    It 'pins every external stylesheet and script to a version with integrity and crossorigin' {
        $tags = [regex]::Matches($script:htmlExportText, "<(?:link|script)\s[^>]*(?:href|src)=[`"']https://[^>]*>")
        $tags.Count | Should -BeGreaterOrEqual 13
        foreach ($tag in $tags) {
            $tag.Value | Should -Match "(?:href|src)=[`"']https://[^`"']*\d+\.\d+\.\d+"
            $tag.Value | Should -Match "integrity=[`"']sha384-[A-Za-z0-9+/]{64}[`"']"
            $tag.Value | Should -Match "crossorigin=[`"']anonymous[`"']"
        }
        $script:htmlExportText | Should -Not -Match "npm/chart\.js['`"]"
    }
}

Describe 'Release workflow pinning' {
    It 'pins the release-job modules and disables persisted checkout credentials' {
        $workflow = Get-Content -LiteralPath (Join-Path $script:repoRoot '.github/workflows/publish-module.yml') -Raw
        $workflow | Should -Match 'Install-Module Pester -RequiredVersion 5\.7\.1 '
        $workflow | Should -Match 'Install-Module PSScriptAnalyzer -RequiredVersion 1\.25\.0 '
        $workflow | Should -Match 'Install-Module Microsoft\.Graph\.Authentication -RequiredVersion 2\.42\.0 '
        $workflow | Should -Not -Match '-MinimumVersion'
        $workflow | Should -Match 'persist-credentials: false'
    }
}
