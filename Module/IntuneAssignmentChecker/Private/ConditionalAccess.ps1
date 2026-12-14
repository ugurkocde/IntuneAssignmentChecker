# Helpers for Get-IntuneConditionalAccessAssignment.
# Conditional Access policies are Entra ID policies, read from identity/conditionalAccess/policies.
# A policy names groups only in conditions.users.includeGroups and conditions.users.excludeGroups,
# by object ID, so groups are matched by ID rather than by name.

function Resolve-IACGroupReference {
    <#
    .SYNOPSIS
    Resolves a group display name or object ID to group information, or returns $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$GroupInput
    )

    if ($GroupInput -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
        $groupInfo = Get-GroupInfo -GroupId $GroupInput
        if (-not $groupInfo.Success) {
            Write-Host "No group found with ID: $GroupInput" -ForegroundColor Red
            return $null
        }
        return $groupInfo
    }

    # Escape the whole filter so names containing &, # or + cannot break the query string.
    $escapedGroupName = $GroupInput -replace "'", "''"
    $filter = [uri]::EscapeDataString("displayName eq '$escapedGroupName'")
    $groupSelect = 'id,displayName,groupTypes,mailEnabled,securityEnabled,mail'
    $groupUri = "$($script:GraphEndpoint.TrimEnd('/'))/beta/groups?`$filter=$filter&`$select=$groupSelect"
    $candidates = @((Invoke-IACGraphRequest -Uri $groupUri -Method GET).value | Where-Object { $null -ne $_ })

    if ($candidates.Count -eq 0) {
        Write-Host "No group found with name: $GroupInput" -ForegroundColor Red
        return $null
    }
    if ($candidates.Count -gt 1) {
        Write-Host "Multiple groups found with name: $GroupInput. Please use the Object ID instead:" -ForegroundColor Red
        foreach ($candidate in $candidates) {
            $candidateInfo = ConvertTo-IntuneGroupInfo -Group $candidate
            Write-Host "  - $($candidateInfo.DisplayName) (ID: $($candidateInfo.Id); Type: $($candidateInfo.GroupType))" -ForegroundColor Yellow
        }
        return $null
    }

    $groupInfo = ConvertTo-IntuneGroupInfo -Group $candidates[0]
    if (-not $groupInfo.Success) {
        Write-Host "The group lookup for '$GroupInput' returned an invalid response without an Object ID." -ForegroundColor Red
        return $null
    }
    return $groupInfo
}

function Get-IACConditionalAccessStateLabel {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$State
    )

    switch ($State) {
        'enabled' { return 'On' }
        'disabled' { return 'Off' }
        'enabledForReportingButNotEnforced' { return 'Report-only' }
    }
    if ([string]::IsNullOrWhiteSpace($State)) { return 'Unknown' }
    return $State
}

function Get-IACConditionalAccessControlSummary {
    <#
    .SYNOPSIS
    Describes a Conditional Access policy's grant controls in one line, such as 'Block access'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Policy
    )

    $labels = @{
        block                = 'Block access'
        mfa                  = 'Require MFA'
        compliantDevice      = 'Require compliant device'
        domainJoinedDevice   = 'Require hybrid joined device'
        approvedApplication  = 'Require approved client app'
        compliantApplication = 'Require app protection policy'
        passwordChange       = 'Require password change'
    }

    $grant = $Policy.grantControls
    $controls = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $grant) {
        foreach ($control in @($grant.builtInControls)) {
            $controlName = [string]$control
            if ([string]::IsNullOrWhiteSpace($controlName)) { continue }
            if ($labels.ContainsKey($controlName)) { $controls.Add($labels[$controlName]) }
            else { $controls.Add($controlName) }
        }

        $strength = $grant.authenticationStrength
        if ($null -ne $strength) {
            $strengthName = [string]$strength.displayName
            if ([string]::IsNullOrWhiteSpace($strengthName)) { $controls.Add('Require authentication strength') }
            else { $controls.Add("Require authentication strength: $strengthName") }
        }

        if (@($grant.termsOfUse | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0) {
            $controls.Add('Require terms of use')
        }
    }

    if ($controls.Count -gt 0) {
        $joiner = if ([string]$grant.operator -eq 'AND') { ' AND ' } else { ' OR ' }
        return ($controls -join $joiner)
    }
    if ($null -ne $Policy.sessionControls) { return 'Session controls only' }
    return 'None'
}

function Resolve-IACConditionalAccessGroupMatch {
    <#
    .SYNOPSIS
    Works out whether a Conditional Access policy applies to a group.

    .DESCRIPTION
    GroupPaths maps each group ID to check (the group itself, then any parent groups) to a label
    that says how it relates to the group being checked, such as 'Direct'. Returns $null when the
    policy neither names one of those groups nor targets All users. Exclusion wins over inclusion,
    as it does in Conditional Access.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Policy,

        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$GroupPaths
    )

    $users = if ($null -ne $Policy.conditions) { $Policy.conditions.users } else { $null }
    if ($null -eq $users) { return $null }

    $includeGroups = @($users.includeGroups | ForEach-Object { [string]$_ })
    $excludeGroups = @($users.excludeGroups | ForEach-Object { [string]$_ })
    $targetsAllUsers = @($users.includeUsers | ForEach-Object { [string]$_ }) -contains 'All'

    $includedVia = [System.Collections.Generic.List[string]]::new()
    $excludedVia = [System.Collections.Generic.List[string]]::new()
    foreach ($groupId in $GroupPaths.Keys) {
        if ($includeGroups -contains [string]$groupId) { $includedVia.Add([string]$GroupPaths[$groupId]) }
        if ($excludeGroups -contains [string]$groupId) { $excludedVia.Add([string]$GroupPaths[$groupId]) }
    }
    $includedByGroup = $includedVia.Count -gt 0
    if ($targetsAllUsers) { $includedVia.Add('All users') }

    $result = if ($excludedVia.Count -gt 0) { 'Excluded' }
    elseif ($includedVia.Count -gt 0) { 'Included' }
    else { return $null }

    return [PSCustomObject]@{
        Result          = $result
        IncludedVia     = $includedVia -join '; '
        ExcludedVia     = $excludedVia -join '; '
        ViaAllUsersOnly = $result -eq 'Included' -and -not $includedByGroup
    }
}
