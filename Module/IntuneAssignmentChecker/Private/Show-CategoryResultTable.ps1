function Show-CategoryResultTable {
    <#
    .SYNOPSIS
        Renders one category result section as a table.
    .DESCRIPTION
        Generalizes the table renderer that lived inside Get-IntuneGroupAssignment
        (Format-PolicyTable). Prints a Cyan section header, a Yellow column header,
        one row per item, and reason-based row coloring:
        Inherited Exclusion = Magenta, Direct Exclusion = Red, Inherited = DarkYellow,
        everything else = White.
        Policy names are always shown in full: the name column widens to fit the longest
        one, and Platform and Scope Tags then shrink to their content to save space.
        The other columns are still truncated.
    .PARAMETER Title
        Section title shown in the header block.
    .PARAMETER Items
        Items to render. Each item is expected to expose id, roleScopeTagIds and
        (optionally) AssignmentReason and CategoryPlatform.
    .PARAMETER GetName
        Resolves the display name for one item. Defaults to displayName, then name,
        then "Unnamed Profile".
    .PARAMETER EmptyMessage
        Message shown when the section has no items. Defaults to "No <Title> found."
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Title,

        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Items,

        [Parameter(Mandatory = $false)]
        [scriptblock]$GetName,

        [Parameter(Mandatory = $false)]
        [string]$EmptyMessage
    )

    if (-not $GetName) {
        $GetName = {
            param($item)
            if (-not [string]::IsNullOrWhiteSpace($item.displayName)) { $item.displayName }
            elseif (-not [string]::IsNullOrWhiteSpace($item.name)) { $item.name }
            else { "Unnamed Profile" }
        }
    }
    if (-not $EmptyMessage) { $EmptyMessage = "No $Title found." }

    $tableSeparator = Get-Separator

    # Create prominent section header
    $headerSeparator = "-" * ($Title.Length + 16)
    Write-Host "`n$headerSeparator" -ForegroundColor Cyan
    Write-Host "------- $Title -------" -ForegroundColor Cyan
    Write-Host "$headerSeparator" -ForegroundColor Cyan

    if ($null -eq $Items -or $Items.Count -eq 0) {
        Write-Host $EmptyMessage -ForegroundColor Gray
        Write-Host $tableSeparator -ForegroundColor Gray
        Write-Host ""
        return
    }

    # Resolve every row first, because the column widths depend on the content
    $nameWidth = 40
    $platformWidth = "Platform".Length + 2
    $scopeTagsWidth = "Scope Tags".Length + 2
    $rows = foreach ($item in $Items) {
        $name = ConvertTo-IACConsoleSafeText (& $GetName $item)

        $platform = Get-PolicyPlatform -Policy $item
        if ($platform -eq 'Unknown' -and $item.CategoryPlatform) { $platform = $item.CategoryPlatform }
        if ($platform.Length -gt 12) { $platform = $platform.Substring(0, 9) + "..." }

        $scopeTags = ConvertTo-IACConsoleSafeText (Get-ScopeTagNames -ScopeTagIds $item.roleScopeTagIds -ScopeTagLookup $script:ScopeTagLookup)
        if ($scopeTags.Length -gt 17) { $scopeTags = $scopeTags.Substring(0, 14) + "..." }

        $id = ConvertTo-IACConsoleSafeText $item.id
        if ($id.Length -gt 27) { $id = $id.Substring(0, 24) + "..." }

        $assignment = ConvertTo-IACConsoleSafeText $(if ($item.AssignmentReason) { $item.AssignmentReason } else { "N/A" })
        if ($assignment.Length -gt 32) { $assignment = $assignment.Substring(0, 29) + "..." }

        $nameWidth = [Math]::Max($nameWidth, $name.Length + 2)
        $platformWidth = [Math]::Max($platformWidth, $platform.Length + 2)
        $scopeTagsWidth = [Math]::Max($scopeTagsWidth, $scopeTags.Length + 2)
        @{ Name = $name; Platform = $platform; ScopeTags = $scopeTags; Id = $id; Assignment = $assignment }
    }

    # Keep the standard layout unless a long name needs the room
    if ($nameWidth -le 40) {
        $platformWidth = 15
        $scopeTagsWidth = 20
    }
    $columnFormat = "{0,-$nameWidth} {1,-$platformWidth} {2,-$scopeTagsWidth} {3,-30} {4,-35}"

    # Create table header
    $headerFormat = $columnFormat -f "Policy Name", "Platform", "Scope Tags", "ID", "Assignment"

    Write-Host $headerFormat -ForegroundColor Yellow
    Write-Host $tableSeparator -ForegroundColor Gray

    # Display each item
    foreach ($row in $rows) {
        $assignment = $row.Assignment
        # Trailing padding would wrap onto an empty line in a narrow window
        $rowFormat = ($columnFormat -f $row.Name, $row.Platform, $row.ScopeTags, $row.Id, $assignment).TrimEnd()
        if ($assignment -match "Inherited Exclusion") {
            Write-Host $rowFormat -ForegroundColor Magenta
        }
        elseif ($assignment -match "Direct Exclusion") {
            Write-Host $rowFormat -ForegroundColor Red
        }
        elseif ($assignment -match "Inherited") {
            Write-Host $rowFormat -ForegroundColor DarkYellow
        }
        else {
            Write-Host $rowFormat -ForegroundColor White
        }
    }
    Write-Host $tableSeparator -ForegroundColor Gray
}
