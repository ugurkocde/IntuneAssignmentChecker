#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $moduleRoot = Join-Path $PSScriptRoot '../../Module/IntuneAssignmentChecker'
    $modulePrivate = Join-Path $moduleRoot 'Private'

    foreach ($privateFile in @(
            'Get-ScopeTagNames', 'Get-PolicyPlatform', 'ConvertTo-IACCsvSafeValue', 'Test-ImportedAdministrativeTemplate',
            'Get-IACNoAssignmentPlaceholder', 'Invoke-IntuneCategoryScan',
            'Get-IACScopeTagInventory', 'Show-Menu'
        )) {
        . (Join-Path $modulePrivate "$privateFile.ps1")
    }
    $categoryRegistry = New-Module -ScriptBlock {
        param($RegistryPath)
        . $RegistryPath
    } -ArgumentList (Join-Path $modulePrivate 'Get-IntuneCategoryDefinition.ps1')
    . (Join-Path $moduleRoot 'html-export.ps1')
    . (Join-Path $moduleRoot 'Public/Get-IntuneScopeTagReport.ps1')
    . (Join-Path $moduleRoot 'Public/New-IntuneHTMLReport.ps1')
    . (Join-Path $moduleRoot 'Public/Invoke-IntuneAssignmentChecker.ps1')

    $script:GraphEndpoint = 'https://graph.test'

    function Get-IntuneEntities { [CmdletBinding()] param([string]$EntityType, [switch]$Quiet) @() }
    function Get-IntuneAssignments { param([string]$EntityType, [string]$EntityId) @() }
    function Get-AppProtectionAssignmentUri { param($Policy) $null }
    function Add-IntentTemplateFamilyInfo { param($IntentPolicies) }
    function Invoke-IACGraphRequest { [CmdletBinding()] param([string]$Uri, [string]$Method) @{ value = @() } }
    function Get-GroupInfo { param([string]$GroupId) @{ DisplayName = "Group $GroupId"; Success = $true } }
    function Export-ResultsIfRequested {
        param(
            [System.Collections.ArrayList]$ExportData,
            [string]$DefaultFileName,
            [switch]$ForceExport,
            [string]$CustomExportPath,
            [switch]$ExportToCSV,
            [switch]$ParameterMode
        )
    }
    function Connect-IntuneAssignmentChecker {}
    function Get-MgContext { @{ Account = 'test@contoso.com' } }
}

Describe 'Scope tag inventory and report' {
    BeforeEach {
        # Tenant state served by the mocks. Single-item lookups are keyed by item id;
        # the value 'THROW' simulates a failed lookup.
        $script:Tags = @(
            [PSCustomObject]@{ id = '0'; displayName = 'Default' }
            [PSCustomObject]@{ id = '5'; displayName = 'Finance' }
            [PSCustomObject]@{ id = '6'; displayName = 'Unused Tag' }
        )
        $script:TagsFail = $false
        $script:Entities = @{}
        $script:Apps = @()
        $script:Singles = @{}
        $script:capturedExport = $null
        $script:boundParameters = $null

        Mock Write-Host {}
        Mock Write-Warning {}
        Mock Add-IntentTemplateFamilyInfo {}
        Mock Get-IntuneAssignments { @() }
        Mock Get-IntuneEntities {
            if ($script:Entities.ContainsKey($EntityType)) { return @($script:Entities[$EntityType]) }
            @()
        }
        Mock Invoke-IACGraphRequest {
            if ($Uri -like '*deviceManagement/roleScopeTags*') {
                if ($script:TagsFail) { throw 'Forbidden' }
                return [PSCustomObject]@{ value = $script:Tags }
            }
            if ($Uri -match 'deviceAppManagement/mobileApps\?') {
                return [PSCustomObject]@{ value = $script:Apps }
            }
            if ($Uri -match '/(?<id>[^/?]+)\?\$select=id,roleScopeTagIds$') {
                $single = $script:Singles[$Matches['id']]
                if ($single -eq 'THROW') { throw 'Single-item lookup failed' }
                return $single
            }
            [PSCustomObject]@{ value = @() }
        }
        Mock Export-ResultsIfRequested { $script:capturedExport = @($ExportData) }
    }

    Context 'Get-IACScopeTagInventory classification' {
        It 'classifies an item whose scope tags all exist as OK without a confirmation lookup' {
            $script:Entities['deviceConfigurations'] = @(
                [PSCustomObject]@{ id = 'cfg-1'; displayName = 'Baseline'; roleScopeTagIds = @('0', '5') }
            )

            $inventory = Get-IACScopeTagInventory
            $row = $inventory.Rows | Where-Object ID -eq 'cfg-1'

            $row.Status | Should -BeExactly 'OK'
            $row.Category | Should -BeExactly 'Device Configuration'
            $row.ScopeTags | Should -BeExactly 'Default, Finance'
            $row.ScopeTagIds | Should -BeExactly '0, 5'
            $row.Note | Should -BeExactly ''
            Should -Invoke Invoke-IACGraphRequest -Exactly 0 -ParameterFilter { $Uri -like '*deviceConfigurations/cfg-1*' }
        }

        It 'flags a scope tag id that is not in the current tag list as deleted' {
            $script:Entities['deviceConfigurations'] = @(
                [PSCustomObject]@{ id = 'cfg-1'; displayName = 'Baseline'; roleScopeTagIds = @('0', '9') }
                [PSCustomObject]@{ id = 'cfg-2'; displayName = 'Other'; roleScopeTagIds = @('9') }
            )

            $inventory = Get-IACScopeTagInventory
            $row = $inventory.Rows | Where-Object ID -eq 'cfg-1'

            $row.Status | Should -BeExactly 'DeletedScopeTag'
            $row.ScopeTags | Should -BeExactly 'Default, Deleted (id: 9)'
            $row.ScopeTagIds | Should -BeExactly '0, 9'
            @($inventory.DeletedTags) | Should -HaveCount 1
            $inventory.DeletedTags[0].Id | Should -BeExactly '9'
            $inventory.DeletedTags[0].ItemCount | Should -Be 2
        }

        It 'treats an empty collection value as OK when the single-item lookup returns Default' {
            $script:Apps = @([PSCustomObject]@{ id = 'app-empty'; displayName = 'Empty In Collection'; roleScopeTagIds = @() })
            $script:Singles['app-empty'] = [PSCustomObject]@{ id = 'app-empty'; roleScopeTagIds = @('0') }

            $inventory = Get-IACScopeTagInventory
            $row = $inventory.Rows | Where-Object ID -eq 'app-empty'

            $row.Status | Should -BeExactly 'OK'
            $row.Category | Should -BeExactly 'Application'
            $row.ScopeTags | Should -BeExactly 'Default'
            Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
                $Uri -eq 'https://graph.test/beta/deviceAppManagement/mobileApps/app-empty?$select=id,roleScopeTagIds'
            }
        }

        It 'classifies an item as NoScopeTag when the single-item lookup is still empty' {
            $script:Entities['deviceConfigurations'] = @([PSCustomObject]@{ id = 'cfg-none'; displayName = 'No Tag'; roleScopeTagIds = @() })
            $script:Singles['cfg-none'] = [PSCustomObject]@{ id = 'cfg-none'; roleScopeTagIds = @() }

            $inventory = Get-IACScopeTagInventory
            $row = $inventory.Rows | Where-Object ID -eq 'cfg-none'

            $row.Status | Should -BeExactly 'NoScopeTag'
            $row.ScopeTags | Should -BeExactly ''
            $row.Note | Should -BeExactly ''
            $inventory.NoScopeTagCount | Should -Be 1
            Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
                $Uri -eq 'https://graph.test/beta/deviceManagement/deviceConfigurations/cfg-none?$select=id,roleScopeTagIds'
            }
        }

        It 'keeps an unverifiable item as NoScopeTag with an explanatory note' {
            $script:Entities['deviceConfigurations'] = @([PSCustomObject]@{ id = 'cfg-fail'; displayName = 'Lookup Fails'; roleScopeTagIds = $null })
            $script:Singles['cfg-fail'] = 'THROW'

            $row = (Get-IACScopeTagInventory).Rows | Where-Object ID -eq 'cfg-fail'

            $row.Status | Should -BeExactly 'NoScopeTag'
            $row.Note | Should -BeExactly 'Could not verify (single-item lookup failed)'
        }

        It 'reports NotSupported when neither the entity nor the single-item lookup exposes roleScopeTagIds' {
            $script:Entities['deviceConfigurations'] = @(
                [PSCustomObject]@{ id = 'cfg-nosupport'; displayName = 'Unsupported Object' }
                @{ id = 'cfg-hash'; displayName = 'Unsupported Hashtable' }
            )
            $script:Singles['cfg-nosupport'] = [PSCustomObject]@{ id = 'cfg-nosupport' }
            $script:Singles['cfg-hash'] = @{ id = 'cfg-hash' }

            $inventory = Get-IACScopeTagInventory

            @($inventory.Rows | Where-Object Status -eq 'NotSupported') | Should -HaveCount 2
            $inventory.NotSupportedCount | Should -Be 2
            $inventory.NoScopeTagCount | Should -Be 0
        }

        It 'reads scope tags from hashtable entities' {
            $script:Entities['deviceConfigurations'] = @(
                @{ id = 'cfg-hash-ok'; displayName = 'Hashtable'; roleScopeTagIds = @('5') }
                @{ id = 'cfg-hash-empty'; displayName = 'Hashtable Empty'; roleScopeTagIds = @() }
            )
            $script:Singles['cfg-hash-empty'] = @{ id = 'cfg-hash-empty'; roleScopeTagIds = @() }

            $rows = (Get-IACScopeTagInventory).Rows

            ($rows | Where-Object ID -eq 'cfg-hash-ok').Status | Should -BeExactly 'OK'
            ($rows | Where-Object ID -eq 'cfg-hash-empty').Status | Should -BeExactly 'NoScopeTag'
        }

        It 'uses the correct single-item URI for Endpoint Security policies from configurationPolicies and intents' {
            $script:Entities['configurationPolicies'] = @([PSCustomObject]@{
                    id = 'es-cfg'; name = 'AV Policy'; roleScopeTagIds = @()
                    templateReference = [PSCustomObject]@{ templateFamily = 'endpointSecurityAntivirus' }
                })
            $script:Entities['deviceManagement/intents'] = @([PSCustomObject]@{
                    id = 'es-intent'; displayName = 'Firewall Intent'; roleScopeTagIds = @()
                    templateReference = [PSCustomObject]@{ templateFamily = 'endpointSecurityFirewall' }
                })
            $script:Singles['es-cfg'] = [PSCustomObject]@{ id = 'es-cfg'; roleScopeTagIds = @('0') }
            $script:Singles['es-intent'] = [PSCustomObject]@{ id = 'es-intent'; roleScopeTagIds = @('0') }

            $rows = (Get-IACScopeTagInventory).Rows

            ($rows | Where-Object ID -eq 'es-cfg').Category | Should -BeExactly 'Endpoint Security - Antivirus'
            ($rows | Where-Object ID -eq 'es-intent').Category | Should -BeExactly 'Endpoint Security - Firewall'
            Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
                $Uri -eq 'https://graph.test/beta/deviceManagement/configurationPolicies/es-cfg?$select=id,roleScopeTagIds'
            }
            Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
                $Uri -eq 'https://graph.test/beta/deviceManagement/intents/es-intent?$select=id,roleScopeTagIds'
            }
        }

        It 'summarizes every scope tag including tags without items' {
            $script:Entities['deviceConfigurations'] = @(
                [PSCustomObject]@{ id = 'cfg-1'; displayName = 'A'; roleScopeTagIds = @('0', '5') }
                [PSCustomObject]@{ id = 'cfg-2'; displayName = 'B'; roleScopeTagIds = @('5') }
            )

            $inventory = Get-IACScopeTagInventory

            @($inventory.Tags | ForEach-Object { "$($_.Id):$($_.Name):$($_.ItemCount)" }) |
                Should -Be @('0:Default:1', '5:Finance:2', '6:Unused Tag:0')
        }

        It 'includes unassigned apps and makes no per-item assignment calls' {
            $script:Apps = @([PSCustomObject]@{ id = 'app-unassigned'; displayName = 'Unassigned App'; roleScopeTagIds = @('5') })
            $script:Entities['deviceConfigurations'] = @([PSCustomObject]@{ id = 'cfg-1'; displayName = 'A'; roleScopeTagIds = @('0') })
            $script:Entities['deviceManagement/intents'] = @([PSCustomObject]@{
                    id = 'es-intent'; displayName = 'Intent'; roleScopeTagIds = @('0')
                    templateReference = [PSCustomObject]@{ templateFamily = 'endpointSecurityFirewall' }
                })

            $inventory = Get-IACScopeTagInventory

            ($inventory.Rows | Where-Object ID -eq 'app-unassigned').Status | Should -BeExactly 'OK'
            $inventory.TotalItems | Should -Be 3
            Should -Invoke Get-IntuneAssignments -Exactly 0
            Should -Invoke Invoke-IACGraphRequest -Exactly 0 -ParameterFilter { $Uri -like '*assignments*' }
            Should -Invoke Invoke-IACGraphRequest -Exactly 0 -ParameterFilter { $Uri -like '*isAssigned*' }
            Should -Invoke Invoke-IACGraphRequest -Exactly 1 -ParameterFilter {
                $Uri -match 'deviceAppManagement/mobileApps\?' -and $Uri -like '*$select=id,displayName,roleScopeTagIds*'
            }
        }

        It 'reads optional workloads with their 403 warning suppressed but keeps warnings for required categories' {
            $script:Entities['deviceConfigurations'] = @([PSCustomObject]@{ id = 'cfg-1'; displayName = 'A'; roleScopeTagIds = @('0') })
            $optionalCount = & $categoryRegistry {
                @(Get-IntuneCategoryDefinition -Audience Effective | Where-Object { $_.OptionalFeature -and $_.Kind -eq 'Entity' }).Count
            }

            $inventory = Get-IACScopeTagInventory

            $inventory.Rows | Should -HaveCount 1
            $optionalCount | Should -BeGreaterThan 0
            Should -Invoke Get-IntuneEntities -Exactly $optionalCount -ParameterFilter { $Quiet -and $WarningAction -eq 'SilentlyContinue' }
            Should -Invoke Get-IntuneEntities -Exactly 1 -ParameterFilter {
                $EntityType -eq 'deviceConfigurations' -and $WarningAction -ne 'SilentlyContinue'
            }
            Should -Invoke Get-IntuneEntities -Exactly 1 -ParameterFilter {
                $EntityType -eq 'virtualEndpoint/provisioningPolicies' -and $WarningAction -eq 'SilentlyContinue'
            }
        }

        It 'stops with a DeviceManagementRBAC.Read.All error when the scope tag list cannot be read' {
            $script:TagsFail = $true

            { Get-IACScopeTagInventory } | Should -Throw '*DeviceManagementRBAC.Read.All*'

            Should -Invoke Get-IntuneEntities -Exactly 0
        }
    }

    Context 'Get-IntuneScopeTagReport filtering and output' {
        BeforeEach {
            $script:Entities['deviceConfigurations'] = @(
                [PSCustomObject]@{ id = 'cfg-ok'; displayName = 'Finance Baseline'; roleScopeTagIds = @('0', '5') }
                [PSCustomObject]@{ id = 'cfg-del'; displayName = 'Deleted Tag Policy'; roleScopeTagIds = @('5', '9') }
                [PSCustomObject]@{ id = 'cfg-none'; displayName = 'No Tag Policy'; roleScopeTagIds = @() }
                [PSCustomObject]@{ id = 'cfg-default'; displayName = 'Default Policy'; roleScopeTagIds = @('0') }
            )
            $script:Singles['cfg-none'] = [PSCustomObject]@{ id = 'cfg-none'; roleScopeTagIds = @() }
        }

        It 'lists every item by default' {
            $rows = @(Get-IntuneScopeTagReport -PassThru)

            $rows | Should -HaveCount 4
            @($rows[0].PSObject.Properties.Name) | Should -Be @('Category', 'Name', 'ID', 'ScopeTags', 'ScopeTagIds', 'Status', 'Note')
        }

        It 'returns deleted and missing items for -ScopeTagStatus Issues' {
            $rows = @(Get-IntuneScopeTagReport -ScopeTagStatus Issues -PassThru)

            @($rows.ID | Sort-Object) | Should -Be @('cfg-del', 'cfg-none')
        }

        It 'returns only items with a deleted scope tag for -ScopeTagStatus Deleted' {
            $rows = @(Get-IntuneScopeTagReport -ScopeTagStatus Deleted -PassThru)

            $rows | Should -HaveCount 1
            $rows[0].ID | Should -BeExactly 'cfg-del'
            $rows[0].Status | Should -BeExactly 'DeletedScopeTag'
        }

        It 'returns only items without a scope tag for -ScopeTagStatus Missing' {
            $rows = @(Get-IntuneScopeTagReport -ScopeTagStatus Missing -PassThru)

            $rows | Should -HaveCount 1
            $rows[0].ID | Should -BeExactly 'cfg-none'
            $rows[0].Status | Should -BeExactly 'NoScopeTag'
        }

        It 'filters by scope tag name case-insensitively' {
            $rows = @(Get-IntuneScopeTagReport -ScopeTagFilter 'fINANCE' -PassThru)

            @($rows.ID | Sort-Object) | Should -Be @('cfg-del', 'cfg-ok')
        }

        It 'combines the status and scope tag name filters' {
            $rows = @(Get-IntuneScopeTagReport -ScopeTagStatus Issues -ScopeTagFilter 'Finance' -PassThru)

            $rows | Should -HaveCount 1
            $rows[0].ID | Should -BeExactly 'cfg-del'
        }

        It 'warns when the requested scope tag name does not exist' {
            $rows = @(Get-IntuneScopeTagReport -ScopeTagFilter 'Nonexistent' -PassThru)

            $rows | Should -HaveCount 0
            Should -Invoke Write-Warning -Exactly 1 -ParameterFilter { $Message -like "*'Nonexistent'*" }
        }

        It 'prints the unique tag summary, deleted ids, and missing count before the item list' {
            Get-IntuneScopeTagReport -ScopeTagStatus Issues

            Should -Invoke Write-Host -ParameterFilter { $Object -like '*Unused Tag*' -and $Object -like '*Finance*' }
            Should -Invoke Write-Host -ParameterFilter { $Object -like '*Deleted (id: 9): 1 item(s)*' }
            Should -Invoke Write-Host -ParameterFilter { $Object -like 'Items without a scope tag: 1*' }
        }

        It 'exports the listed rows with formula-safe values through Export-ResultsIfRequested' {
            $script:Entities['deviceConfigurations'] = @([PSCustomObject]@{ id = 'cfg-formula'; displayName = '=HYPERLINK("x")'; roleScopeTagIds = @('0') })

            Get-IntuneScopeTagReport -ExportToCSV -ExportPath 'report.csv'

            Should -Invoke Export-ResultsIfRequested -Exactly 1 -ParameterFilter {
                $DefaultFileName -eq 'IntuneScopeTagReport.csv' -and $CustomExportPath -eq 'report.csv' -and $ExportToCSV
            }
            $script:capturedExport | Should -HaveCount 1
            $script:capturedExport[0].Name | Should -BeExactly "'=HYPERLINK(""x"")"
        }

        It 'does not stop or prompt when called with -PassThru and no filters' {
            Mock Read-Host { throw 'Read-Host must not be called' }

            { Get-IntuneScopeTagReport -PassThru } | Should -Not -Throw
        }

        It 'prompts for the status filter and an optional tag name in interactive mode' {
            $script:answers = [System.Collections.Queue]::new(@('3', ''))
            Mock Read-Host { $script:answers.Dequeue() }

            Get-IntuneScopeTagReport

            Should -Invoke Read-Host -Exactly 2
            $script:capturedExport | Should -HaveCount 1
            $script:capturedExport[0].ID | Should -BeExactly 'cfg-del'
        }

        It 'fails before any scan when the scope tag list cannot be read' {
            $script:TagsFail = $true

            { Get-IntuneScopeTagReport -PassThru } | Should -Throw '*DeviceManagementRBAC.Read.All*'
            Should -Invoke Get-IntuneEntities -Exactly 0
        }
    }

    Context 'Invoke-IntuneAssignmentChecker option 17' {
        BeforeEach {
            Mock Connect-IntuneAssignmentChecker {}
            Mock Get-MgContext { @{ Account = 'test@contoso.com' } }
            Mock Get-IntuneScopeTagReport { $script:boundParameters = @($PSBoundParameters.Keys) }
        }

        It 'dispatches -ShowScopeTagReport with the status and tag filter' {
            Invoke-IntuneAssignmentChecker -ShowScopeTagReport -ScopeTagStatus Issues -ScopeTagFilter 'Finance' -ExportToCSV

            Should -Invoke Get-IntuneScopeTagReport -Exactly 1 -ParameterFilter {
                $ScopeTagStatus -eq 'Issues' -and $ScopeTagFilter -eq 'Finance' -and $ExportToCSV
            }
        }

        It 'does not pass -ScopeTagStatus unless it was supplied so the cmdlet can prompt' {
            Invoke-IntuneAssignmentChecker -ShowScopeTagReport

            Should -Invoke Get-IntuneScopeTagReport -Exactly 1
            $script:boundParameters | Should -Not -Contain 'ScopeTagStatus'
        }

        It 'rejects an unknown -ScopeTagStatus value' {
            { Invoke-IntuneAssignmentChecker -ShowScopeTagReport -ScopeTagStatus Bogus } |
                Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
        }

        It 'lists option 17 in the menu' {
            $script:menuLines = [System.Collections.Generic.List[string]]::new()
            Mock Write-Host { if ($Object) { $script:menuLines.Add("$Object") } }

            Show-Menu

            $script:menuLines | Should -Contain '  [17] Scope Tag Report (deleted, missing, or specific scope tags)'
        }
    }

    Context 'HTML report Scope Tags section' {
        BeforeEach {
            $script:ScopeTagLookup = @{ '0' = 'Default' }
            Mock Get-AppProtectionAssignmentUri { $null }
            Mock Get-IACScopeTagInventory {
                [PSCustomObject]@{
                    Rows              = @(
                        [PSCustomObject]@{ Category = 'Device Configuration'; Name = 'Fine Policy'; ID = 'ok-1'; ScopeTags = 'Default'; ScopeTagIds = '0'; Status = 'OK'; Note = '' }
                        [PSCustomObject]@{ Category = 'Device Configuration'; Name = '<script>alert(1)</script>'; ID = 'del-1'; ScopeTags = 'Default, Deleted (id: 9)'; ScopeTagIds = '0, 9'; Status = 'DeletedScopeTag'; Note = '' }
                        [PSCustomObject]@{ Category = 'Application'; Name = 'Untagged & Co'; ID = 'none-1'; ScopeTags = ''; ScopeTagIds = ''; Status = 'NoScopeTag'; Note = 'Could not verify (single-item lookup failed)' }
                    )
                    Tags              = @([PSCustomObject]@{ Name = 'Default'; Id = '0'; ItemCount = 2 }, [PSCustomObject]@{ Name = '<b>Evil</b>'; Id = '5'; ItemCount = 0 })
                    DeletedTags       = @([PSCustomObject]@{ Id = '9'; ItemCount = 1 })
                    NoScopeTagCount   = 1
                    NotSupportedCount = 0
                    TotalItems        = 3
                    TagLookup         = @{ '0' = 'Default' }
                    Errors            = @()
                    Skipped           = @()
                }
            }
        }

        It 'renders the unique tag summary and only the issue rows, HTML-encoded' {
            $htmlPath = Join-Path $TestDrive 'scope/report.html'
            New-Item -ItemType Directory -Path (Split-Path $htmlPath -Parent) -Force | Out-Null

            Export-HTMLReport -FilePath $htmlPath -SkipCSVReport

            $html = Get-Content -Path $htmlPath -Raw
            $html | Should -Match "id='scopetags-tab'"
            $html | Should -Match "id='scopetags'"
            $html | Should -Match 'Scope Tag Summary'
            $html | Should -Match 'Deleted \(id: 9\)'
            $html | Should -Match 'Items with Deleted or Missing Scope Tags \(2\)'
            $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
            $html | Should -Not -Match '<script>alert\(1\)</script>'
            $html | Should -Match '&lt;b&gt;Evil&lt;/b&gt;'
            $html | Should -Match 'Untagged &amp; Co'
            $html | Should -Match 'Could not verify \(single-item lookup failed\)'
            $html | Should -Not -Match 'Fine Policy'
        }

        It 'keeps the CSV companion schema unchanged' {
            $htmlPath = Join-Path $TestDrive 'scope-csv/report.html'
            $csvPath = Join-Path $TestDrive 'scope-csv/report.csv'
            New-Item -ItemType Directory -Path (Split-Path $htmlPath -Parent) -Force | Out-Null

            Export-HTMLReport -FilePath $htmlPath -CSVReportPath $csvPath

            (Get-Content -Path $csvPath -Raw).Trim() |
                Should -BeExactly '"Category","Name","ID","Type","Platform","ScopeTags","AssignmentType","AssignedTo","Filter"'
        }

        It 'still writes the report with a notice when the scope tags cannot be read' {
            Mock Get-IACScopeTagInventory { throw 'Could not read the role scope tags (DeviceManagementRBAC.Read.All).' }
            $htmlPath = Join-Path $TestDrive 'scope-fail/report.html'
            New-Item -ItemType Directory -Path (Split-Path $htmlPath -Parent) -Force | Out-Null

            { Export-HTMLReport -FilePath $htmlPath -SkipCSVReport } | Should -Not -Throw

            $htmlPath | Should -Exist
            (Get-Content -Path $htmlPath -Raw) | Should -Match 'scope tag section could not be generated'
            Should -Invoke Write-Warning -Exactly 1 -ParameterFilter { $Message -like 'Scope tag section unavailable*' }
        }
    }
}
