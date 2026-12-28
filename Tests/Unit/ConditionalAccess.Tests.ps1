#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $moduleRoot = Join-Path $PSScriptRoot '../../Module/IntuneAssignmentChecker'

    function Invoke-MgGraphRequest {
        param([string]$Uri, [string]$Method, [object]$Body, [string]$ErrorAction)
        $null = $Uri
        $null = $Method
        $null = $Body
        $null = $ErrorAction
    }
    function Connect-IntuneAssignmentChecker { param() }
    function Get-MgContext { param([string]$ErrorAction) $null = $ErrorAction; [PSCustomObject]@{ TenantId = 'test' } }

    . (Join-Path $moduleRoot 'Private/Invoke-IACGraphRequest.ps1')
    . (Join-Path $moduleRoot 'Private/ConvertTo-IACCsvSafeValue.ps1')
    . (Join-Path $moduleRoot 'Private/Export-PolicyData.ps1')
    . (Join-Path $moduleRoot 'Private/Export-ResultsIfRequested.ps1')
    . (Join-Path $moduleRoot 'Private/Show-SaveFileDialog.ps1')
    . (Join-Path $moduleRoot 'Private/ConvertTo-IntuneGroupInfo.ps1')
    . (Join-Path $moduleRoot 'Private/Get-GroupInfo.ps1')
    . (Join-Path $moduleRoot 'Private/Get-TransitiveGroupMembership.ps1')
    . (Join-Path $moduleRoot 'Private/Get-Separator.ps1')
    . (Join-Path $moduleRoot 'Private/ConditionalAccess.ps1')
    . (Join-Path $moduleRoot 'Private/Show-Menu.ps1')
    . (Join-Path $moduleRoot 'Public/Get-IntuneConditionalAccessAssignment.ps1')
    . (Join-Path $moduleRoot 'Public/Invoke-IntuneAssignmentChecker.ps1')

    $script:GroupId = '95a4b0a3-1338-4f01-8f84-479339e1dc01'
    $script:ParentId = '11111111-2222-3333-4444-555555555555'
    $script:OtherId = '99999999-8888-7777-6666-555555555555'

    function New-TestCaPolicy {
        param(
            [string]$Name,
            [string]$State = 'enabled',
            [string[]]$IncludeGroups = @(),
            [string[]]$ExcludeGroups = @(),
            [string[]]$IncludeUsers = @(),
            [string[]]$BuiltInControls = @('block'),
            [string]$Operator = 'OR'
        )
        return @{
            id            = "policy-$Name"
            displayName   = $Name
            state         = $State
            conditions    = @{
                users = @{
                    includeUsers  = $IncludeUsers
                    excludeUsers  = @()
                    includeGroups = $IncludeGroups
                    excludeGroups = $ExcludeGroups
                }
            }
            grantControls = @{ operator = $Operator; builtInControls = $BuiltInControls }
        }
    }
}

Describe 'Resolve-IACConditionalAccessGroupMatch' {
    BeforeAll {
        $script:Paths = [ordered]@{
            $script:GroupId  = 'Direct'
            $script:ParentId = 'Parent group: Parent'
        }
    }

    It 'reports a direct inclusion' {
        $match = Resolve-IACConditionalAccessGroupMatch -Policy (New-TestCaPolicy -Name A -IncludeGroups $script:GroupId) -GroupPaths $script:Paths

        $match.Result | Should -Be 'Included'
        $match.IncludedVia | Should -Be 'Direct'
        $match.ExcludedVia | Should -Be ''
        $match.ViaAllUsersOnly | Should -BeFalse
    }

    It 'reports a direct exclusion' {
        $match = Resolve-IACConditionalAccessGroupMatch -Policy (New-TestCaPolicy -Name A -IncludeGroups $script:OtherId -ExcludeGroups $script:GroupId) -GroupPaths $script:Paths

        $match.Result | Should -Be 'Excluded'
        $match.ExcludedVia | Should -Be 'Direct'
        $match.IncludedVia | Should -Be ''
    }

    It 'lets exclusion win when a parent group is included' {
        $policy = New-TestCaPolicy -Name A -IncludeGroups $script:ParentId -ExcludeGroups $script:GroupId
        $match = Resolve-IACConditionalAccessGroupMatch -Policy $policy -GroupPaths $script:Paths

        $match.Result | Should -Be 'Excluded'
        $match.IncludedVia | Should -Be 'Parent group: Parent'
        $match.ExcludedVia | Should -Be 'Direct'
    }

    It 'reports an inclusion through a parent group' {
        $match = Resolve-IACConditionalAccessGroupMatch -Policy (New-TestCaPolicy -Name A -IncludeGroups $script:ParentId) -GroupPaths $script:Paths

        $match.Result | Should -Be 'Included'
        $match.IncludedVia | Should -Be 'Parent group: Parent'
    }

    It 'marks a policy that applies only through All users' {
        $match = Resolve-IACConditionalAccessGroupMatch -Policy (New-TestCaPolicy -Name A -IncludeUsers 'All') -GroupPaths $script:Paths

        $match.Result | Should -Be 'Included'
        $match.IncludedVia | Should -Be 'All users'
        $match.ViaAllUsersOnly | Should -BeTrue
    }

    It 'reports an exclusion from an All users policy' {
        $policy = New-TestCaPolicy -Name A -IncludeUsers 'All' -ExcludeGroups $script:ParentId
        $match = Resolve-IACConditionalAccessGroupMatch -Policy $policy -GroupPaths $script:Paths

        $match.Result | Should -Be 'Excluded'
        $match.IncludedVia | Should -Be 'All users'
        $match.ExcludedVia | Should -Be 'Parent group: Parent'
        $match.ViaAllUsersOnly | Should -BeFalse
    }

    It 'matches group IDs regardless of case' {
        $policy = New-TestCaPolicy -Name A -ExcludeGroups $script:GroupId.ToUpperInvariant()

        (Resolve-IACConditionalAccessGroupMatch -Policy $policy -GroupPaths $script:Paths).Result | Should -Be 'Excluded'
    }

    It 'returns nothing for a policy that does not involve the group' {
        Resolve-IACConditionalAccessGroupMatch -Policy (New-TestCaPolicy -Name A -IncludeGroups $script:OtherId) -GroupPaths $script:Paths | Should -BeNullOrEmpty
    }

    It 'returns the matched group IDs as given in GroupPaths' {
        $policy = New-TestCaPolicy -Name A -IncludeUsers 'All' -IncludeGroups $script:ParentId -ExcludeGroups $script:GroupId.ToUpperInvariant()
        $match = Resolve-IACConditionalAccessGroupMatch -Policy $policy -GroupPaths $script:Paths

        $match.ExcludedGroupIds | Should -Be @($script:GroupId)
        $match.IncludedGroupIds | Should -Be @($script:ParentId)
        $match.TargetsAllUsers | Should -BeTrue
    }

    It 'returns nothing for a policy without user conditions' {
        Resolve-IACConditionalAccessGroupMatch -Policy @{ id = 'x'; displayName = 'x'; conditions = @{} } -GroupPaths $script:Paths | Should -BeNullOrEmpty
        Resolve-IACConditionalAccessGroupMatch -Policy @{ id = 'y'; displayName = 'y' } -GroupPaths $script:Paths | Should -BeNullOrEmpty
    }
}

Describe 'Group check wording and table' {
    BeforeAll {
        $script:Paths = [ordered]@{
            $script:GroupId  = 'Direct'
            $script:ParentId = 'Parent group: All Staff'
        }
        $script:ParentMap = @{ $script:ParentId = 'All Staff' }

        function Get-TestReason {
            param([hashtable]$Policy)
            $match = Resolve-IACConditionalAccessGroupMatch -Policy $Policy -GroupPaths $script:Paths
            Get-IACConditionalAccessAssignmentReason -Match $match -DirectGroupId $script:GroupId -ParentGroupMap $script:ParentMap
        }
    }

    It 'words matches like the group check''s other assignment reasons' {
        Get-TestReason (New-TestCaPolicy -Name A -IncludeGroups $script:GroupId) | Should -BeExactly 'Direct Assignment'
        Get-TestReason (New-TestCaPolicy -Name A -ExcludeGroups $script:GroupId) | Should -BeExactly 'Direct Exclusion'
        Get-TestReason (New-TestCaPolicy -Name A -IncludeGroups $script:ParentId) | Should -BeExactly 'Inherited (via All Staff)'
        Get-TestReason (New-TestCaPolicy -Name A -IncludeUsers 'All' -ExcludeGroups $script:ParentId) | Should -BeExactly 'Inherited Exclusion (via All Staff)'
        Get-TestReason (New-TestCaPolicy -Name A -IncludeUsers 'All') | Should -BeExactly 'All Users'
        Get-TestReason (New-TestCaPolicy -Name A -IncludeGroups $script:GroupId, $script:ParentId) | Should -BeExactly 'Direct Assignment; Inherited (via All Staff)'
    }

    It 'colors exclusions and inherited rows and shortens long values' {
        Mock Write-Host {}
        $items = @(
            [PSCustomObject]@{ PolicyName = 'P' * 50; State = 'On'; Controls = 'Block access'; AssignmentReason = 'Direct Exclusion' }
            [PSCustomObject]@{ PolicyName = 'Two'; State = 'Report-only'; Controls = 'Require MFA'; AssignmentReason = 'Inherited Exclusion (via All Staff)' }
            [PSCustomObject]@{ PolicyName = 'Three'; State = 'Off'; Controls = 'Require MFA'; AssignmentReason = 'Inherited (via All Staff)' }
            [PSCustomObject]@{ PolicyName = 'Four'; State = 'On'; Controls = 'Require MFA'; AssignmentReason = 'Direct Assignment' }
        )

        Show-IACConditionalAccessResultTable -Title 'Conditional Access Policies' -Items $items -Note 'note text'

        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { "$Object" -like "$('P' * 34)... *" -and $ForegroundColor -eq 'Red' }
        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { "$Object" -like 'Two *' -and $ForegroundColor -eq 'Magenta' }
        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { "$Object" -like 'Three *' -and $ForegroundColor -eq 'DarkYellow' }
        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { "$Object" -like 'Four *' -and $ForegroundColor -eq 'White' }
        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { $Object -eq 'note text' }
    }

    It 'shows the empty message' {
        Mock Write-Host {}

        Show-IACConditionalAccessResultTable -Title 'Conditional Access Policies' -Items @() -EmptyMessage 'Nothing here.'

        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { $Object -eq 'Nothing here.' }
    }
}

Describe 'Conditional Access labels' {
    It 'labels policy states' {
        Get-IACConditionalAccessStateLabel -State 'enabled' | Should -Be 'On'
        Get-IACConditionalAccessStateLabel -State 'disabled' | Should -Be 'Off'
        Get-IACConditionalAccessStateLabel -State 'enabledForReportingButNotEnforced' | Should -Be 'Report-only'
        Get-IACConditionalAccessStateLabel -State 'somethingNew' | Should -Be 'somethingNew'
        Get-IACConditionalAccessStateLabel -State '' | Should -Be 'Unknown'
    }

    It 'describes a block policy' {
        Get-IACConditionalAccessControlSummary -Policy (New-TestCaPolicy -Name A) | Should -Be 'Block access'
    }

    It 'joins controls with the policy operator' {
        Get-IACConditionalAccessControlSummary -Policy (New-TestCaPolicy -Name A -BuiltInControls 'mfa', 'compliantDevice') |
            Should -Be 'Require MFA OR Require compliant device'
        Get-IACConditionalAccessControlSummary -Policy (New-TestCaPolicy -Name A -BuiltInControls 'mfa', 'compliantDevice' -Operator 'AND') |
            Should -Be 'Require MFA AND Require compliant device'
    }

    It 'names an authentication strength and keeps unknown controls' {
        $policy = New-TestCaPolicy -Name A -BuiltInControls 'futureControl'
        $policy.grantControls.authenticationStrength = @{ id = 'x'; displayName = 'Phishing-resistant MFA' }

        Get-IACConditionalAccessControlSummary -Policy $policy |
            Should -Be 'futureControl OR Require authentication strength: Phishing-resistant MFA'
    }

    It 'describes policies without grant controls' {
        Get-IACConditionalAccessControlSummary -Policy @{ grantControls = $null; sessionControls = @{ signInFrequency = @{ value = 1 } } } |
            Should -Be 'Session controls only'
        Get-IACConditionalAccessControlSummary -Policy @{ grantControls = $null } | Should -Be 'None'
    }
}

Describe 'Get-IntuneConditionalAccessAssignment' {
    BeforeEach {
        $script:GraphEndpoint = 'https://graph.test'
        Mock Write-Host {}
        Mock Out-Host {}
        Mock Read-Host { '' }

        $script:Policies = @(
            New-TestCaPolicy -Name 'Block unmanaged' -IncludeUsers 'All' -ExcludeGroups $script:GroupId
            New-TestCaPolicy -Name 'Require MFA for parent' -IncludeGroups $script:ParentId -BuiltInControls 'mfa'
            New-TestCaPolicy -Name 'All users MFA' -IncludeUsers 'All' -BuiltInControls 'mfa'
            New-TestCaPolicy -Name 'Unrelated' -IncludeGroups $script:OtherId
            New-TestCaPolicy -Name 'Report only' -State 'enabledForReportingButNotEnforced' -IncludeGroups $script:GroupId
        )
        Mock Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/identity/conditionalAccess/policies' } {
            @{ value = $script:Policies }
        }
        Mock Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/groups?*' } {
            @{ value = @(@{ id = $script:GroupId; displayName = '!Mgmt.Exemption'; securityEnabled = $true; groupTypes = @() }) }
        }
        Mock Get-TransitiveGroupMembership {
            [System.Collections.ArrayList]@([PSCustomObject]@{ id = $script:ParentId; displayName = 'Parent' })
        }
    }

    It 'requires a connection' {
        $script:GraphEndpoint = $null

        { Get-IntuneConditionalAccessAssignment -GroupNames 'x' } | Should -Throw '*Not connected*'
    }

    It 'returns direct and parent group matches, exclusions first, and counts All users policies' {
        $rows = @(Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -PassThru)

        $rows.PolicyName | Should -Be @('Block unmanaged', 'Report only', 'Require MFA for parent')
        $rows[0].Result | Should -Be 'Excluded'
        $rows[0].IncludedVia | Should -Be 'All users'
        $rows[0].ExcludedVia | Should -Be 'Direct'
        $rows[0].State | Should -Be 'On'
        $rows[0].Controls | Should -Be 'Block access'
        $rows[1].State | Should -Be 'Report-only'
        $rows[2].IncludedVia | Should -Be 'Parent group: Parent'
        $rows[2].GroupName | Should -Be '!Mgmt.Exemption'
        $rows[2].GroupId | Should -Be $script:GroupId
        $rows[2].PolicyId | Should -Be 'policy-Require MFA for parent'
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like '1 more policy targets All users and does not exclude*' } -Times 1 -Exactly
        Should -Invoke Read-Host -Times 0 -Exactly
    }

    It 'lists All users policies when asked' {
        $rows = @(Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -IncludeAllUsersPolicies -PassThru)

        $allUsersRow = $rows | Where-Object PolicyName -eq 'All users MFA'
        $allUsersRow.Result | Should -Be 'Included'
        $allUsersRow.IncludedVia | Should -Be 'All users'
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like '*more polic* All users*' } -Times 0 -Exactly
    }

    It 'checks only the group itself with -IncludeNestedGroups:$false' {
        $rows = @(Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -IncludeNestedGroups:$false -PassThru)

        $rows.PolicyName | Should -Not -Contain 'Require MFA for parent'
        Should -Invoke Get-TransitiveGroupMembership -Times 0 -Exactly
    }

    It 'returns nothing without -PassThru' {
        Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' | Should -BeNullOrEmpty
    }

    It 'escapes the group name filter' {
        Get-IntuneConditionalAccessAssignment -GroupNames "R&D O'Brien" | Out-Null

        Should -Invoke Invoke-IACGraphRequest -ParameterFilter {
            $Uri -like '*/groups?*' -and $Uri -like '*R%26D%20O%27%27Brien*' -and $Uri -notlike '*R&D*'
        } -Times 1 -Exactly
    }

    It 'looks up object IDs directly' {
        Mock Get-GroupInfo { [PSCustomObject]@{ Id = $script:GroupId; DisplayName = 'By ID'; Success = $true } }

        $rows = @(Get-IntuneConditionalAccessAssignment -GroupNames $script:GroupId -PassThru)

        $rows[0].GroupName | Should -Be 'By ID'
        Should -Invoke Get-GroupInfo -Times 1 -Exactly
        Should -Invoke Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/groups?*' } -Times 0 -Exactly
    }

    It 'checks each comma-separated group' {
        Mock Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/groups?*' -and $Uri -like '*Second*' } {
            @{ value = @(@{ id = $script:OtherId; displayName = 'Second'; securityEnabled = $true }) }
        }

        $rows = @(Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption, Second' -IncludeNestedGroups:$false -PassThru)

        ($rows | Where-Object GroupName -eq 'Second').PolicyName | Should -Be 'Unrelated'
        Should -Invoke Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/identity/conditionalAccess/policies' } -Times 1 -Exactly
    }

    It 'skips an ambiguous group name' {
        Mock Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/groups?*' } {
            @{ value = @(@{ id = 'a'; displayName = 'Dup' }, @{ id = 'b'; displayName = 'Dup' }) }
        }

        Get-IntuneConditionalAccessAssignment -GroupNames 'Dup' -PassThru | Should -BeNullOrEmpty
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like 'Multiple groups found*' } -Times 1 -Exactly
    }

    It 'explains a refused request' {
        Mock Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/identity/conditionalAccess/policies' } {
            $exception = [System.Exception]::new('Insufficient privileges to complete the operation.')
            $exception.Data['StatusCode'] = 403
            throw $exception
        }

        $rows = Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -PassThru -ErrorVariable caErrors -ErrorAction SilentlyContinue

        # -ErrorVariable also collects the caught Graph exception, so look for the command's own message.
        $rows | Should -BeNullOrEmpty
        @($caErrors | Where-Object { "$_" -like 'Microsoft Graph refused*Policy.Read.All*Global Reader*' }).Count | Should -Be 1
        Should -Invoke Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/groups?*' } -Times 0 -Exactly
    }

    It 'reports other failures without the permission advice' {
        Mock Invoke-IACGraphRequest -ParameterFilter { $Uri -like '*/identity/conditionalAccess/policies' } { throw 'Service unavailable' }

        Get-IntuneConditionalAccessAssignment -GroupNames 'x' -ErrorVariable caErrors -ErrorAction SilentlyContinue

        @($caErrors | Where-Object { "$_" -eq 'Could not read Conditional Access policies: Service unavailable' }).Count | Should -Be 1
        @($caErrors | Where-Object { "$_" -like '*Policy.Read.All*' }).Count | Should -Be 0
    }

    It 'exports CSV-safe values' {
        $script:Policies = @(New-TestCaPolicy -Name '=HYPERLINK("x")' -IncludeGroups $script:GroupId)
        $path = Join-Path $TestDrive 'ca.csv'

        Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -ExportToCSV -ExportPath $path

        $csv = @(Import-Csv -LiteralPath $path)
        $csv.Count | Should -Be 1
        $csv[0].PolicyName | Should -Be "'=HYPERLINK(`"x`")"
        $csv[0].GroupName | Should -Be '!Mgmt.Exemption'
        $csv[0].Result | Should -Be 'Included'
    }

    It 'uses the shared export prompt when -ExportToCSV is not passed' {
        $script:Policies = @(New-TestCaPolicy -Name 'Block legacy auth' -IncludeGroups $script:GroupId)
        $path = Join-Path $TestDrive 'not-requested.csv'
        Mock Read-Host { 'n' } -ParameterFilter { $Prompt -like '*export the results to CSV*' }

        Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -ExportPath $path

        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { $Prompt -like '*export the results to CSV*' }
        Test-Path -LiteralPath $path | Should -BeFalse
    }

    It 'does not prompt to export when -PassThru is used' {
        $script:Policies = @(New-TestCaPolicy -Name 'Block legacy auth' -IncludeGroups $script:GroupId)

        $rows = @(Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -PassThru)

        $rows.Count | Should -Be 1
        Should -Invoke Read-Host -Times 0 -Exactly -ParameterFilter { $Prompt -like '*export the results to CSV*' }
    }

    It 'does not create a CSV when nothing matches' {
        $script:Policies = @(New-TestCaPolicy -Name 'Unrelated' -IncludeGroups $script:OtherId)
        $path = Join-Path $TestDrive 'empty.csv'

        Get-IntuneConditionalAccessAssignment -GroupNames '!Mgmt.Exemption' -ExportToCSV -ExportPath $path -WarningAction SilentlyContinue

        Test-Path -LiteralPath $path | Should -BeFalse
    }
}

Describe 'Conditional Access menu integration' {
    BeforeEach {
        Mock Write-Host {}
        Mock Connect-IntuneAssignmentChecker {}
        Mock Get-MgContext { [PSCustomObject]@{ TenantId = 'test' } }
        Mock Get-IntuneConditionalAccessAssignment {}
        Mock Read-Host { '' }
    }

    It 'adds option 19 and keeps option 18' {
        Show-Menu

        Should -Invoke Write-Host -ParameterFilter { $Object -like '*`[19`] Check Conditional Access*' } -Times 1 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like '*`[18`] Deep Search*' } -Times 1 -Exactly
    }

    It 'runs in parameter mode without prompting and leaves nested groups on by default' {
        Invoke-IntuneAssignmentChecker -CheckConditionalAccess -GroupNames 'Exemption' -ExportToCSV -ExportPath ./ca.csv

        Should -Invoke Read-Host -Times 0 -Exactly
        Should -Invoke Get-IntuneConditionalAccessAssignment -Times 1 -Exactly -ParameterFilter {
            $GroupNames -eq 'Exemption' -and $ExportToCSV -and $ExportPath -eq './ca.csv' -and
            -not $PesterBoundParameters.ContainsKey('IncludeNestedGroups') -and -not $IncludeAllUsersPolicies
        }
    }

    It 'forwards nested group and All users choices' {
        Invoke-IntuneAssignmentChecker -CheckConditionalAccess -GroupNames 'Exemption' -IncludeNestedGroups:$false -IncludeAllUsersPolicies

        Should -Invoke Get-IntuneConditionalAccessAssignment -Times 1 -Exactly -ParameterFilter {
            $PesterBoundParameters.ContainsKey('IncludeNestedGroups') -and -not $IncludeNestedGroups -and $IncludeAllUsersPolicies
        }
    }
}
