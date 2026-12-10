function Search-IntuneSettingDeep {
    <#
    .SYNOPSIS
    Searches the values and names configured in Intune policies.

    .DESCRIPTION
    Performs a read-only search of Settings Catalog and Endpoint Security policies, device
    configuration profiles (including custom OMA-URI settings and decoded macOS/iOS XML or
    plist payloads), Administrative Templates, and device compliance policies.

    Unlike Search-IntuneSetting, which starts from the setting definition catalog, this
    command inspects what is configured in each policy. Settings Catalog choice IDs are
    resolved to their Microsoft Graph display labels.

    Values identified as secret are never matched and are shown as [REDACTED]. A setting
    whose name looks sensitive, such as one containing 'password', hides its text value;
    true/false values, and numbers and choices in Microsoft-defined settings, stay visible.
    Policy families or policies that cannot be read are reported, because a search with
    scan errors cannot prove that a setting is absent.

    .PARAMETER Keyword
    Text to find in setting names, friendly names, and configured values. Matching is
    case-insensitive and also ignores spaces and punctuation.

    .PARAMETER ExportToCSV
    Exports matching settings using the shared export flow. When a CSV is written,
    any scan errors are written beside it with an .errors.csv extension.

    .PARAMETER ExportPath
    Optional destination for -ExportToCSV. When omitted, the export asks for a path.

    .PARAMETER ExcludeCompliance
    Skips device compliance policies, which are scanned by default.

    .PARAMETER IncludePolicyMetadata
    Also returns matches in policy metadata such as IDs, timestamps, and OData types.

    .PARAMETER PassThru
    Returns the result objects to the pipeline.

    .EXAMPLE
    Search-IntuneSettingDeep -Keyword 'Audit Group Membership'

    .EXAMPLE
    Search-IntuneSettingDeep -Keyword MicrosoftEntraSSO -ExportToCSV -ExportPath ./deep-search.csv

    .EXAMPLE
    $rows = Search-IntuneSettingDeep -Keyword Telemetry -ExcludeCompliance -PassThru
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0, HelpMessage = "Text to find in configured setting names and values")]
        [ValidateNotNullOrEmpty()]
        [string]$Keyword,

        [Parameter()]
        [switch]$ExportToCSV,

        [Parameter()]
        [string]$ExportPath,

        [Parameter()]
        [switch]$ExcludeCompliance,

        [Parameter()]
        [switch]$IncludePolicyMetadata,

        [Parameter()]
        [switch]$PassThru
    )

    if ([string]::IsNullOrWhiteSpace($Keyword)) {
        throw 'Keyword cannot be blank.'
    }
    if ([string]::IsNullOrWhiteSpace($script:GraphEndpoint)) {
        throw 'Not connected. Run Connect-IntuneAssignmentChecker first.'
    }

    $graphBase = $script:GraphEndpoint.TrimEnd('/')
    $definitions = Get-IACSettingDefinitionLookup
    Write-Host "Loaded $($definitions.Count) friendly setting names." -ForegroundColor DarkGray

    $state = New-IACDeepSearchState
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($family in @(Get-IACDeepSearchFamily -IncludeCompliance (-not $ExcludeCompliance))) {
        Write-Host "Scanning $($family.Name)..." -ForegroundColor Cyan
        try {
            $policies = @((Invoke-IACGraphRequest -Uri "$graphBase/beta/$($family.List)" -Method GET).value |
                    Where-Object { $null -ne $_ })
        }
        catch {
            $state.ScanErrors.Add([PSCustomObject]@{ Family = $family.Name; Policy = '(listing)'; Error = $_.Exception.Message })
            Write-Warning "Could not list $($family.Name): $($_.Exception.Message)"
            continue
        }
        Write-Host "  Retrieved $($policies.Count) policies." -ForegroundColor DarkGray

        foreach ($policy in $policies) {
            $policyId = [string](Get-IACDeepProperty -InputObject $policy -Name 'id')
            if ([string]::IsNullOrWhiteSpace($policyId)) { continue }
            $policyName = [string](Get-IACDeepProperty -InputObject $policy -Name 'name')
            if (-not $policyName) { $policyName = [string](Get-IACDeepProperty -InputObject $policy -Name 'displayName') }
            if (-not $policyName) { $policyName = $policyId }

            $detailPath = $family.Detail.Replace('{id}', [uri]::EscapeDataString($policyId))
            $scope = @{ Keyword = $Keyword; Family = $family; PolicyName = $policyName; PolicyId = $policyId }
            try {
                $detail = Invoke-IACGraphRequest -Uri "$graphBase/beta/$detailPath" -Method GET
                $state.PoliciesScanned++
                $policyMatches = switch ($family.Kind) {
                    'SettingsCatalog' {
                        Find-IACCatalogSettingMatch @scope -Settings @($detail.value) -Definitions $definitions -State $state
                    }
                    'AdministrativeTemplate' {
                        Find-IACAdministrativeTemplateMatch @scope -DefinitionValues @($detail.value)
                    }
                    default {
                        Find-IACPolicyObjectMatch @scope -Policy $detail -IncludePolicyMetadata ([bool]$IncludePolicyMetadata) -State $state
                    }
                }
                foreach ($match in @($policyMatches)) {
                    if ($null -ne $match) { $results.Add($match) }
                }
            }
            catch {
                $state.ScanErrors.Add([PSCustomObject]@{ Family = $family.Name; Policy = $policyName; Error = $_.Exception.Message })
                Write-Warning "Could not scan '$policyName' ($($family.Name)): $($_.Exception.Message)"
            }
        }
    }

    Write-Host "Scanned $($state.PoliciesScanned) policies and decoded $($state.DecodedPayloads) XML payloads. Found $($results.Count) matching settings." -ForegroundColor Cyan
    Write-Host "Choice labels: $($state.ChoiceResolved) resolved; $($state.ChoiceFallback) raw fallbacks; $($state.ChoiceRequests) metadata requests." -ForegroundColor DarkGray

    if ($state.ChoiceWarnings.Count -gt 0) {
        Write-Warning "$($state.ChoiceWarnings.Count) choice label lookup(s) failed; raw values were preserved."
        $state.ChoiceWarnings | Format-Table DefinitionId, Error -Wrap | Out-Host
    }
    if ($state.ScanErrors.Count -gt 0) {
        Write-Warning "$($state.ScanErrors.Count) scan error(s): some policies or settings were not fully searched. Negative results are NOT conclusive."
        $state.ScanErrors | Format-Table Family, Policy, Error -Wrap | Out-Host
    }
    elseif ($state.PoliciesScanned -eq 0) {
        Write-Warning 'No policies were found in the scanned policy families.'
    }

    if ($results.Count -eq 0) {
        Write-Host 'No matching settings found.' -ForegroundColor Yellow
    }
    else {
        $results | Format-Table PolicyName, SettingName, MatchedValue, PolicyType -AutoSize -Wrap | Out-Host
    }

    if ($results.Count -gt 0) {
        try {
            $exportData = [System.Collections.ArrayList]@(ConvertTo-IACDeepSearchCsvRow -InputObject $results.ToArray())
            $csvPath = Export-ResultsIfRequested -ExportData $exportData -DefaultFileName 'IntuneSettingDeepSearch.csv' `
                -ForceExport:$ExportToCSV -CustomExportPath $ExportPath -ExportToCSV:$ExportToCSV `
                -ParameterMode:($parameterMode -or $PassThru) -PassThruCsvPath -ErrorAction Stop
            if ($csvPath -and $state.ScanErrors.Count -gt 0) {
                $errorsPath = [System.IO.Path]::ChangeExtension($csvPath, '.errors.csv')
                ConvertTo-IACDeepSearchCsvRow -InputObject $state.ScanErrors.ToArray() |
                    Export-Csv -LiteralPath $errorsPath -NoTypeInformation -Encoding utf8 -ErrorAction Stop
                Write-Warning "Scan errors exported to $errorsPath"
            }
        }
        catch {
            Write-Error "Could not export deep search results: $($_.Exception.Message)"
        }
    }

    if ($PassThru) { $results.ToArray() }
}
