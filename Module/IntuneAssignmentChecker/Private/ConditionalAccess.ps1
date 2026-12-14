# Helpers for Get-IntuneConditionalAccessAssignment and the Conditional Access section of
# Get-IntuneGroupAssignment.
# Conditional Access policies are Entra ID policies, read from identity/conditionalAccess/policies.
# A policy names groups only in conditions.users.includeGroups and conditions.users.excludeGroups,
# by object ID, so groups are matched by ID rather than by name.

function Get-IACConditionalAccessPolicy {
    <#
    .SYNOPSIS
    Returns every Conditional Access policy in the tenant. Throws when Graph refuses the request.
    #>
    [CmdletBinding()]
    param()

    $graphBase = $script:GraphEndpoint.TrimEnd('/')
    $response = Invoke-IACGraphRequest -Uri "$graphBase/beta/identity/conditionalAccess/policies" -Method GET
    # Callers wrap the call in @(), so an empty tenant returns an empty array.
    $response.value | Where-Object { $null -ne $_ }
}

function Get-IACConditionalAccessErrorMessage {
    <#
    .SYNOPSIS
    Explains why Conditional Access policies could not be read, naming the permission on a 403.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $message = $ErrorRecord.Exception.Message
    $statusCode = if ($ErrorRecord.Exception.Data.Contains('StatusCode')) { $ErrorRecord.Exception.Data['StatusCode'] } else { $null }
    if ($statusCode -eq 403 -or $message -match '(?i)\b403\b|Forbidden|Authorization_RequestDenied|AccessDenied') {
        return ("Microsoft Graph refused to list Conditional Access policies. Grant Policy.Read.All: " +
            "as an application permission with admin consent for certificate, client secret or token sign-in, " +
            "or as a delegated permission for interactive sign-in, where the account also needs a role that can " +
            "read Conditional Access, such as Global Reader or Security Reader. Details: $message")
    }
    return "Could not read Conditional Access policies: $message"
}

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
    $includedGroupIds = [System.Collections.Generic.List[string]]::new()
    $excludedGroupIds = [System.Collections.Generic.List[string]]::new()
    foreach ($groupId in $GroupPaths.Keys) {
        if ($includeGroups -contains [string]$groupId) {
            $includedVia.Add([string]$GroupPaths[$groupId])
            $includedGroupIds.Add([string]$groupId)
        }
        if ($excludeGroups -contains [string]$groupId) {
            $excludedVia.Add([string]$GroupPaths[$groupId])
            $excludedGroupIds.Add([string]$groupId)
        }
    }
    $includedByGroup = $includedVia.Count -gt 0
    if ($targetsAllUsers) { $includedVia.Add('All users') }

    $result = if ($excludedVia.Count -gt 0) { 'Excluded' }
    elseif ($includedVia.Count -gt 0) { 'Included' }
    else { return $null }

    # The ID lists hold the GroupPaths keys that matched, so callers can look them up again.
    return [PSCustomObject]@{
        Result           = $result
        IncludedVia      = $includedVia -join '; '
        ExcludedVia      = $excludedVia -join '; '
        IncludedGroupIds = $includedGroupIds.ToArray()
        ExcludedGroupIds = $excludedGroupIds.ToArray()
        TargetsAllUsers  = $targetsAllUsers
        ViaAllUsersOnly  = $result -eq 'Included' -and -not $includedByGroup
    }
}

function Get-IACConditionalAccessAssignmentReason {
    <#
    .SYNOPSIS
    Words a Conditional Access match like the group check's other assignment reasons,
    such as 'Direct Exclusion' or 'Inherited (via Parent)'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Match,

        [Parameter(Mandatory = $true)]
        [string]$DirectGroupId,

        [Parameter(Mandatory = $false)]
        [hashtable]$ParentGroupMap = @{}
    )

    $isExcluded = $Match.Result -eq 'Excluded'
    $groupIds = if ($isExcluded) { @($Match.ExcludedGroupIds) } else { @($Match.IncludedGroupIds) }
    $reasons = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $groupIds) {
        if ($id -eq $DirectGroupId) {
            $reasons.Add($(if ($isExcluded) { 'Direct Exclusion' } else { 'Direct Assignment' }))
        }
        elseif ($ParentGroupMap.ContainsKey($id)) {
            $parentName = $ParentGroupMap[$id]
            $reasons.Add($(if ($isExcluded) { "Inherited Exclusion (via $parentName)" } else { "Inherited (via $parentName)" }))
        }
    }
    if ($reasons.Count -eq 0 -and -not $isExcluded -and $Match.TargetsAllUsers) { $reasons.Add('All Users') }
    return ($reasons -join '; ')
}

function Show-IACConditionalAccessResultTable {
    <#
    .SYNOPSIS
    Renders the group check's Conditional Access section in the style of Show-CategoryResultTable.
    .PARAMETER Items
    Objects with PolicyName, State, Controls and AssignmentReason.
    .PARAMETER Note
    Optional line shown under the table, such as the count of All users policies not listed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Title,

        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Items,

        [Parameter(Mandatory = $false)]
        [string]$EmptyMessage,

        [Parameter(Mandatory = $false)]
        [string]$Note
    )

    if (-not $EmptyMessage) { $EmptyMessage = "No $Title found." }
    $tableSeparator = Get-Separator

    $headerSeparator = "-" * ($Title.Length + 16)
    Write-Host "`n$headerSeparator" -ForegroundColor Cyan
    Write-Host "------- $Title -------" -ForegroundColor Cyan
    Write-Host "$headerSeparator" -ForegroundColor Cyan

    if ($null -eq $Items -or $Items.Count -eq 0) {
        Write-Host $EmptyMessage -ForegroundColor Gray
    }
    else {
        $shorten = {
            param([string]$Text, [int]$Width)
            if ($Text.Length -gt $Width) { return $Text.Substring(0, $Width - 3) + '...' }
            return $Text
        }
        Write-Host ("{0,-40} {1,-12} {2,-35} {3,-35}" -f 'Policy Name', 'State', 'Controls', 'Assignment') -ForegroundColor Yellow
        Write-Host $tableSeparator -ForegroundColor Gray
        foreach ($item in $Items) {
            $assignment = if ($item.AssignmentReason) { [string]$item.AssignmentReason } else { 'N/A' }
            $rowFormat = "{0,-40} {1,-12} {2,-35} {3,-35}" -f (& $shorten ([string]$item.PolicyName) 37),
                (& $shorten ([string]$item.State) 11), (& $shorten ([string]$item.Controls) 32), (& $shorten $assignment 32)
            $color = if ($assignment -match 'Inherited Exclusion') { 'Magenta' }
            elseif ($assignment -match 'Direct Exclusion') { 'Red' }
            elseif ($assignment -match 'Inherited') { 'DarkYellow' }
            else { 'White' }
            Write-Host $rowFormat -ForegroundColor $color
        }
    }
    if ($Note) { Write-Host $Note -ForegroundColor DarkGray }
    Write-Host $tableSeparator -ForegroundColor Gray
    if ($null -eq $Items -or $Items.Count -eq 0) { Write-Host "" }
}
