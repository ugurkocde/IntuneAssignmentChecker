#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $private = Join-Path $PSScriptRoot '../../Module/IntuneAssignmentChecker/Private'
    . (Join-Path $private 'ConvertTo-IACNormalizedAssignment.ps1')
    . (Join-Path $private 'Get-IntuneAssignments.ps1')
    . (Join-Path $private 'Test-ImportedAdministrativeTemplate.ps1')
    . (Join-Path $private 'Get-IntuneCategoryDefinition.ps1')
    $script:GraphEndpoint = 'https://graph.test'
    function Invoke-IACGraphRequest {
        param([string]$Uri, [string]$Method)
        $null = $Uri
        $null = $Method
        @{ value = @() }
    }
}

Describe 'macOS shell script assignment coverage' {
    BeforeEach {
        Mock Write-Warning {}
        # Graph returns the script itself with its expanded assignments, not a value collection.
        Mock Invoke-IACGraphRequest {
            @{
                id = 'script-1'
                displayName = 'Script One'
                assignments = @(
                    [PSCustomObject]@{
                        id = 'assignment-include'
                        target = [PSCustomObject]@{
                            '@odata.type' = '#microsoft.graph.groupAssignmentTarget'
                            groupId = 'group-1'
                            deviceAndAppManagementAssignmentFilterId = 'filter-1'
                            deviceAndAppManagementAssignmentFilterType = 'include'
                        }
                    }
                    [PSCustomObject]@{
                        id = 'assignment-exclude'
                        target = [PSCustomObject]@{
                            '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'
                            groupId = 'group-2'
                        }
                    }
                    [PSCustomObject]@{
                        id = 'assignment-all-devices'
                        target = [PSCustomObject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' }
                    }
                    [PSCustomObject]@{
                        id = 'assignment-all-users'
                        target = [PSCustomObject]@{ '@odata.type' = '#microsoft.graph.allLicensedUsersAssignmentTarget' }
                    }
                )
            }
        }
    }

    It 'selects only the script ID while expanding assignments because the assignments navigation path returns HTTP 400' {
        $assignments = @(Get-IntuneAssignments -EntityType deviceShellScripts -EntityId 'script-1')

        $assignments | Should -HaveCount 4
        Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
            $Uri -eq 'https://graph.test/beta/deviceManagement/deviceShellScripts/script-1?$select=id&$expand=assignments' -and $Method -eq 'Get'
        }
        Should -Invoke Invoke-IACGraphRequest -Exactly 0 -ParameterFilter { $Uri -like '*/assignments' -or $Uri -like '*groupAssignments*' }
        Should -Invoke Write-Warning -Exactly 0
    }

    It 'normalizes group, exclusion, filter, All Devices and All Users targets' {
        $assignments = @(Get-IntuneAssignments -EntityType deviceShellScripts -EntityId 'script-1')

        $assignments.Reason | Should -Be @('Group Assignment', 'Group Exclusion', 'All Devices', 'All Users')
        $assignments.AssignmentMode | Should -Be @('Include', 'Exclude', 'Include', 'Include')
        $assignments[0].GroupId | Should -BeExactly 'group-1'
        $assignments[0].FilterId | Should -BeExactly 'filter-1'
        $assignments[0].FilterType | Should -BeExactly 'include'
        $assignments[1].GroupId | Should -BeExactly 'group-2'
    }

    It 'keeps only direct assignments and exclusions for the checked group ids' {
        $assignments = @(Get-IntuneAssignments -EntityType deviceShellScripts -EntityId 'script-1' -GroupIds @('group-1', 'group-2'))

        $assignments.Reason | Should -Be @('Direct Assignment', 'Direct Exclusion')
        $assignments.GroupId | Should -Be @('group-1', 'group-2')
    }

    It 'returns no assignments and no warning for a script without assignments' -ForEach @(
        @{ Case = 'an empty assignments list'; Response = @{ id = 'script-2'; assignments = @() } }
        @{ Case = 'no assignments property'; Response = @{ id = 'script-2' } }
    ) {
        $script:emptyResponse = $Response
        Mock Invoke-IACGraphRequest { $script:emptyResponse }

        $assignments = @(Get-IntuneAssignments -EntityType deviceShellScripts -EntityId 'script-2')

        $assignments | Should -HaveCount 0
        Should -Invoke Write-Warning -Exactly 0
    }

    It 'keeps reading the value collection for other entity types' {
        Mock Invoke-IACGraphRequest {
            @{ value = @([PSCustomObject]@{ target = [PSCustomObject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }) }
        }

        $assignments = @(Get-IntuneAssignments -EntityType deviceManagementScripts -EntityId 'ps-1')

        $assignments.Reason | Should -Be @('All Devices')
        Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
            $Uri -eq "https://graph.test/beta/deviceManagement/deviceManagementScripts('ps-1')/assignments"
        }
    }
}

Describe 'macOS shell script category' {
    It 'is a macOS entity category in the shared Platform Scripts bucket for <Audience>' -ForEach @(
        @{ Audience = 'GroupContext'; ExportCategory = 'Platform Scripts'; BucketKey = 'PlatformScripts' }
        @{ Audience = 'AllPolicies'; ExportCategory = 'Platform Scripts'; BucketKey = 'PlatformScripts' }
        @{ Audience = 'Search'; ExportCategory = 'Platform Script'; BucketKey = 'SearchResults' }
    ) {
        $categories = @(Get-IntuneCategoryDefinition -Audience $Audience)
        $shellScripts = @($categories | Where-Object Id -eq 'ShellScripts')
        $platformScripts = @($categories | Where-Object Id -eq 'PlatformScripts')

        $shellScripts | Should -HaveCount 1
        $shellScripts[0].Kind | Should -BeExactly 'Entity'
        $shellScripts[0].EntityType | Should -BeExactly 'deviceShellScripts'
        $shellScripts[0].AssignmentEntityType | Should -BeExactly 'deviceShellScripts'
        $shellScripts[0].Platform | Should -BeExactly 'macOS'
        $shellScripts[0].BucketOnly | Should -BeFalse
        $shellScripts[0].BucketKeys | Should -Be @($BucketKey)
        $shellScripts[0].ExportCategory | Should -BeExactly $ExportCategory
        $shellScripts[0].BucketKeys | Should -Be $platformScripts[0].BucketKeys
        $shellScripts[0].ExportCategory | Should -BeExactly $platformScripts[0].ExportCategory

        # Registered after the Windows scripts, so a shared bucket is exported once under their label.
        [array]::IndexOf(@($categories.Id), 'ShellScripts') | Should -BeGreaterThan ([array]::IndexOf(@($categories.Id), 'PlatformScripts'))
    }
}
