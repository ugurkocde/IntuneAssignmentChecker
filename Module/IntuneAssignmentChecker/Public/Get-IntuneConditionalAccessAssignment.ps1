function Get-IntuneConditionalAccessAssignment {
    <#
    .SYNOPSIS
    Shows which Conditional Access policies include or exclude a group.

    .DESCRIPTION
    Reads the tenant's Conditional Access policies and reports each policy that names the group,
    or a group it is nested in, under its users and groups conditions. Conditional Access applies
    nested group membership, so parent groups are checked by default.

    A group that a policy both includes and excludes is reported as Excluded, because exclusion
    wins in Conditional Access. Policies that target All users also cover the group's members
    unless they exclude the group; they are counted, and listed with -IncludeAllUsersPolicies.

    Requires the Microsoft Graph permission Policy.Read.All. With interactive sign-in, the account
    also needs an Entra role that can read Conditional Access, such as Global Reader or Security
    Reader.

    .PARAMETER GroupNames
    Group display names or object IDs, separated by commas. Prompts when omitted.

    .PARAMETER IncludeNestedGroups
    Also checks the groups that the group is a member of, directly or through other groups.
    Enabled by default; use -IncludeNestedGroups:$false to check only the group itself.

    .PARAMETER IncludeAllUsersPolicies
    Also lists policies that apply to the group only because they target All users.

    .PARAMETER ExportToCSV
    Exports the results to CSV. Without -ExportPath, asks for a path.

    .PARAMETER ExportPath
    Optional destination for -ExportToCSV. When omitted, the export asks for a path.

    .PARAMETER PassThru
    Returns the result objects to the pipeline.

    .EXAMPLE
    Get-IntuneConditionalAccessAssignment -GroupNames 'CA Exclusions - Break Glass'

    .EXAMPLE
    Get-IntuneConditionalAccessAssignment -GroupNames 'Finance, Sales' -IncludeAllUsersPolicies -ExportToCSV -ExportPath ./ca-groups.csv

    .EXAMPLE
    $rows = Get-IntuneConditionalAccessAssignment -GroupNames 12345678-1234-1234-1234-123456789012 -IncludeNestedGroups:$false -PassThru
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, HelpMessage = 'Group names or Object IDs to check, comma-separated')]
        [string]$GroupNames,

        [Parameter()]
        [switch]$IncludeNestedGroups,

        [Parameter()]
        [switch]$IncludeAllUsersPolicies,

        [Parameter()]
        [switch]$ExportToCSV,

        [Parameter()]
        [string]$ExportPath,

        [Parameter()]
        [switch]$PassThru
    )

    if ([string]::IsNullOrWhiteSpace($script:GraphEndpoint)) {
        throw 'Not connected. Run Connect-IntuneAssignmentChecker first.'
    }

    $groupInput = $GroupNames
    if ([string]::IsNullOrWhiteSpace($groupInput)) {
        Write-Host 'Please enter Group names or Object IDs, separated by commas (,): ' -ForegroundColor Cyan
        Write-Host "Example: 'Marketing Team, 12345678-1234-1234-1234-123456789012'" -ForegroundColor Gray
        $groupInput = Read-Host
    }
    $groupInputs = @($groupInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($groupInputs.Count -eq 0) {
        Write-Host 'No group information provided. Please try again.' -ForegroundColor Red
        return
    }

    $checkNestedGroups = if ($PSBoundParameters.ContainsKey('IncludeNestedGroups')) { [bool]$IncludeNestedGroups } else { $true }

    Write-Host 'Reading Conditional Access policies...' -ForegroundColor Cyan
    try {
        $policies = @(Get-IACConditionalAccessPolicy)
    }
    catch {
        Write-Error (Get-IACConditionalAccessErrorMessage -ErrorRecord $_)
        return
    }
    Write-Host "  Retrieved $($policies.Count) policies." -ForegroundColor DarkGray
    if ($policies.Count -eq 0) {
        Write-Warning 'No Conditional Access policies were returned.'
        return
    }

    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $groupInputs) {
        Write-Host "`nProcessing input: $item" -ForegroundColor Yellow
        try {
            $group = Resolve-IACGroupReference -GroupInput $item
        }
        catch {
            Write-Warning "Could not look up group '$item': $($_.Exception.Message)"
            continue
        }
        if ($null -eq $group) { continue }
        Write-Host "Found group: $($group.DisplayName) (ID: $($group.Id))" -ForegroundColor Green

        # The group itself comes first, so 'Direct' is listed before parent groups.
        $groupPaths = [ordered]@{ ([string]$group.Id) = 'Direct' }
        if ($checkNestedGroups) {
            Write-Host 'Checking parent group memberships...' -ForegroundColor Yellow
            $parentGroups = @(Get-TransitiveGroupMembership -GroupId $group.Id)
            foreach ($parentGroup in $parentGroups) {
                $parentId = [string]$parentGroup.id
                if ([string]::IsNullOrWhiteSpace($parentId) -or $groupPaths.Contains($parentId)) { continue }
                $groupPaths[$parentId] = "Parent group: $($parentGroup.displayName)"
            }
            if ($parentGroups.Count -gt 0) {
                Write-Host "Found $($parentGroups.Count) parent group(s): $($parentGroups.displayName -join ', ')" -ForegroundColor Green
            }
            else {
                Write-Host 'No parent groups found.' -ForegroundColor Gray
            }
        }

        $groupRows = [System.Collections.Generic.List[object]]::new()
        $hiddenAllUsersPolicies = 0
        foreach ($policy in $policies) {
            $match = Resolve-IACConditionalAccessGroupMatch -Policy $policy -GroupPaths $groupPaths
            if ($null -eq $match) { continue }
            if ($match.ViaAllUsersOnly -and -not $IncludeAllUsersPolicies) {
                $hiddenAllUsersPolicies++
                continue
            }

            $groupRows.Add([PSCustomObject]@{
                    GroupName   = $group.DisplayName
                    GroupId     = $group.Id
                    PolicyName  = [string]$policy.displayName
                    PolicyId    = [string]$policy.id
                    State       = Get-IACConditionalAccessStateLabel -State ([string]$policy.state)
                    Result      = $match.Result
                    IncludedVia = $match.IncludedVia
                    ExcludedVia = $match.ExcludedVia
                    Controls    = Get-IACConditionalAccessControlSummary -Policy $policy
                })
        }

        $sortedRows = @($groupRows | Sort-Object Result, PolicyName)
        if ($sortedRows.Count -eq 0) {
            $scopeText = if ($checkNestedGroups) { 'this group or its parent groups' } else { 'this group' }
            Write-Host "No Conditional Access policies include or exclude $scopeText." -ForegroundColor Yellow
        }
        else {
            $sortedRows | Format-Table PolicyName, State, Result, IncludedVia, ExcludedVia, Controls -AutoSize -Wrap | Out-Host
        }
        if ($hiddenAllUsersPolicies -gt 0) {
            $allUsersText = if ($hiddenAllUsersPolicies -eq 1) { 'policy targets All users and does not' } else { 'policies target All users and do not' }
            Write-Host ("$hiddenAllUsersPolicies more $allUsersText exclude this group, so they also cover its members. " +
                'To list them, use -IncludeAllUsersPolicies or answer Y when the menu asks.') -ForegroundColor DarkGray
        }

        foreach ($row in $sortedRows) { $results.Add($row) }
    }

    # Same export contract as the other search commands; Export-PolicyData makes the cells CSV-safe.
    if ($results.Count -gt 0) {
        try {
            Export-ResultsIfRequested -ExportData ([System.Collections.ArrayList]@($results)) `
                -DefaultFileName 'IntuneConditionalAccessAssignment.csv' `
                -ForceExport:$ExportToCSV -CustomExportPath $ExportPath -ExportToCSV:$ExportToCSV `
                -ParameterMode:($parameterMode -or $PassThru) -ErrorAction Stop
        }
        catch {
            Write-Error "Could not export Conditional Access results: $($_.Exception.Message)"
        }
    }
    elseif ($ExportToCSV) {
        Write-Warning 'No matching policies to export; CSV file not created.'
    }

    if ($PassThru) { $results.ToArray() }
}
