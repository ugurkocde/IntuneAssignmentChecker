function Get-IntuneScopeTagReport {
    <#
    .SYNOPSIS
    Reports every Intune item with its role scope tags, including deleted and missing tags.

    .DESCRIPTION
    Lists all unique scope tags with their item counts, then one row per Intune item with
    its resolved scope tag names. Items are classified as:

    - OK: every scope tag on the item exists.
    - DeletedScopeTag: at least one scope tag id on the item no longer exists.
    - NoScopeTag: the item has no scope tag (confirmed with a single-item lookup).
    - NotSupported: the item type does not expose scope tags.

    The report reads item metadata only and makes no per-item assignment calls. It requires
    the DeviceManagementRBAC.Read.All permission and stops with an error when the scope tag
    list cannot be read.

    .PARAMETER ScopeTagStatus
    Limits the item list. All shows every item. Issues shows deleted and missing scope tags.
    Deleted shows items that reference a deleted scope tag. Missing shows items without a
    scope tag. The default is All.

    .PARAMETER ScopeTagFilter
    Shows only items that carry the scope tag with this name (case-insensitive).

    .PARAMETER ExportToCSV
    Exports the listed rows to CSV.

    .PARAMETER ExportPath
    Path of the exported CSV file. The default file name is IntuneScopeTagReport.csv.

    .PARAMETER PassThru
    Returns the listed rows as objects with the columns Category, Name, ID, ScopeTags,
    ScopeTagIds, Status, and Note.

    .EXAMPLE
    Get-IntuneScopeTagReport

    .EXAMPLE
    Get-IntuneScopeTagReport -ScopeTagStatus Issues -ExportToCSV -ExportPath ./scope-tag-issues.csv

    .EXAMPLE
    Get-IntuneScopeTagReport -ScopeTagFilter 'Finance' -PassThru
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [ValidateSet('All', 'Issues', 'Deleted', 'Missing')]
        [string]$ScopeTagStatus = 'All',

        [Parameter()]
        [string]$ScopeTagFilter,

        [Parameter()]
        [switch]$ExportToCSV,

        [Parameter()]
        [string]$ExportPath,

        [Parameter()]
        [switch]$PassThru
    )

    Write-Host "Scope Tag Report selected" -ForegroundColor Green

    if ([string]::IsNullOrWhiteSpace($script:GraphEndpoint)) {
        Write-Error 'Connect first with Connect-IntuneAssignmentChecker.'
        return
    }

    # Interactive menu use: nothing was supplied up front, so ask for the filters.
    $isInteractive = -not $parameterMode -and -not $PassThru -and -not $ExportToCSV -and
        [string]::IsNullOrWhiteSpace($ExportPath) -and [string]::IsNullOrWhiteSpace($ScopeTagFilter) -and
        -not $PSBoundParameters.ContainsKey('ScopeTagStatus')
    if ($isInteractive) {
        Write-Host "`nWhich items do you want to list?" -ForegroundColor Cyan
        Write-Host "  [1] All items (default)" -ForegroundColor White
        Write-Host "  [2] Issues only (deleted or missing scope tags)" -ForegroundColor White
        Write-Host "  [3] Deleted scope tags only" -ForegroundColor White
        Write-Host "  [4] Missing scope tags only" -ForegroundColor White
        $statusChoice = Read-Host
        $ScopeTagStatus = switch ("$statusChoice".Trim()) {
            '2' { 'Issues' }
            '3' { 'Deleted' }
            '4' { 'Missing' }
            default { 'All' }
        }
        Write-Host "Enter a scope tag name to filter by (leave empty for all): " -ForegroundColor Cyan
        $ScopeTagFilter = Read-Host
    }

    Write-Host "Reading scope tags and items..." -ForegroundColor Yellow
    $inventory = Get-IACScopeTagInventory -ShowProgress

    foreach ($scanError in @($inventory.Errors)) {
        Write-Warning "Category '$($scanError.DisplayName)' could not be read; its items are missing from this report: $($scanError.Message)"
    }

    $filterName = "$ScopeTagFilter".Trim()
    if ($filterName -and -not @($inventory.TagLookup.Values | Where-Object { $_ -ieq $filterName })) {
        Write-Warning "No scope tag named '$filterName' exists in this tenant."
    }

    $rows = @($inventory.Rows)
    switch ($ScopeTagStatus) {
        'Issues' { $rows = @($rows | Where-Object { $_.Status -in @('DeletedScopeTag', 'NoScopeTag') }) }
        'Deleted' { $rows = @($rows | Where-Object { $_.Status -eq 'DeletedScopeTag' }) }
        'Missing' { $rows = @($rows | Where-Object { $_.Status -eq 'NoScopeTag' }) }
    }
    if ($filterName) {
        $rows = @($rows | Where-Object {
                $matchesTag = $false
                foreach ($tagId in @($_.ScopeTagIds -split ', ' | Where-Object { $_ })) {
                    if ($inventory.TagLookup.ContainsKey($tagId) -and $inventory.TagLookup[$tagId] -ieq $filterName) { $matchesTag = $true; break }
                }
                $matchesTag
            })
    }

    if (-not $PassThru) {
        Write-Host "`n------- Scope Tags -------" -ForegroundColor Cyan
        Write-Host (@($inventory.Tags | Select-Object Name, Id, @{ Name = 'Items'; Expression = { $_.ItemCount } }) |
                Format-Table -AutoSize | Out-String)
        if ($inventory.DeletedTags.Count -gt 0) {
            Write-Host "Deleted scope tag IDs still referenced:" -ForegroundColor Yellow
            foreach ($deletedTag in $inventory.DeletedTags) {
                Write-Host "  Deleted (id: $($deletedTag.Id)): $($deletedTag.ItemCount) item(s)" -ForegroundColor Yellow
            }
        }
        else {
            Write-Host "No deleted scope tag IDs are referenced." -ForegroundColor Gray
        }
        Write-Host "Items without a scope tag: $($inventory.NoScopeTagCount)" -ForegroundColor $(if ($inventory.NoScopeTagCount -gt 0) { 'Yellow' } else { 'Gray' })
        if ($inventory.NotSupportedCount -gt 0) {
            Write-Host "Items whose type does not support scope tags: $($inventory.NotSupportedCount)" -ForegroundColor Gray
        }

        $filterText = "status: $ScopeTagStatus"
        if ($filterName) { $filterText += ", scope tag: $filterName" }
        Write-Host "`n------- Items ($filterText) -------" -ForegroundColor Cyan
        if ($rows.Count -eq 0) {
            Write-Host "No items match the selected filters." -ForegroundColor Gray
        }
        else {
            Write-Host (@($rows | Select-Object Category, Name, ID, ScopeTags, Status, Note) | Format-Table -AutoSize | Out-String)
        }
        Write-Host "Showing $($rows.Count) of $($inventory.TotalItems) item(s)." -ForegroundColor Green
    }

    $exportData = [System.Collections.ArrayList]::new()
    foreach ($row in $rows) {
        $null = $exportData.Add([PSCustomObject][ordered]@{
                Category    = ConvertTo-IACCsvSafeValue $row.Category
                Name        = ConvertTo-IACCsvSafeValue $row.Name
                ID          = ConvertTo-IACCsvSafeValue $row.ID
                ScopeTags   = ConvertTo-IACCsvSafeValue $row.ScopeTags
                ScopeTagIds = ConvertTo-IACCsvSafeValue $row.ScopeTagIds
                Status      = $row.Status
                Note        = ConvertTo-IACCsvSafeValue $row.Note
            })
    }
    Export-ResultsIfRequested -ExportData $exportData -DefaultFileName "IntuneScopeTagReport.csv" -ForceExport:$ExportToCSV -CustomExportPath $ExportPath -ExportToCSV:$ExportToCSV -ParameterMode:($parameterMode -or $PassThru)

    if ($PassThru) { $rows }
}
