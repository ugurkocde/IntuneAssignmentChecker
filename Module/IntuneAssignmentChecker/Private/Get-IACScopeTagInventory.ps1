function Get-IACScopeTagInventory {
    <#
    .SYNOPSIS
    Builds a tenant-wide inventory of Intune items and their role scope tags.

    .DESCRIPTION
    Shared by Get-IntuneScopeTagReport and the HTML report. Reads the current role
    scope tag list, walks every item of the Effective category inventory without
    fetching any assignments, and classifies each item as OK, DeletedScopeTag,
    NoScopeTag, or NotSupported.

    An empty roleScopeTagIds value from a collection endpoint is not proof that an
    item has no scope tag (some collections return an empty list for items whose
    single-item GET returns Default), so empty values are confirmed with a
    single-item GET before an item is classified as NoScopeTag.

    Throws when the role scope tag list cannot be read. A '0'-only fallback is never
    used because it would flag every custom tag as deleted.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$ShowProgress
    )

    # Entities are hashtables or PSCustomObjects depending on the Graph transport, so
    # property presence has to be tested for both shapes.
    function Test-ScopeTagProperty {
        param($InputObject)
        if ($null -eq $InputObject) { return $false }
        if ($InputObject -is [System.Collections.IDictionary]) { return $InputObject.Contains('roleScopeTagIds') }
        return ($null -ne $InputObject.PSObject.Properties['roleScopeTagIds'])
    }

    function Get-ScopeTagIdList {
        param($InputObject)
        if ($null -eq $InputObject) { return @() }
        return @(@($InputObject.roleScopeTagIds) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" })
    }

    function Get-ConfirmationUri {
        param([string]$EntityType, [string]$Id, [bool]$FromIntents)
        $escapedId = [System.Uri]::EscapeDataString($Id)
        $base = if ($FromIntents) { "$script:GraphEndpoint/beta/deviceManagement/intents" }
        elseif ($EntityType -like 'deviceAppManagement/*') { "$script:GraphEndpoint/beta/$EntityType" }
        else { "$script:GraphEndpoint/beta/deviceManagement/$EntityType" }
        return "$base/$escapedId" + '?$select=id,roleScopeTagIds'
    }

    # 1. Current scope tags. Failure must stop the report: without this list a deleted
    # tag cannot be told apart from an existing one.
    $tagLookup = @{}
    try {
        $tagResponse = Invoke-IACGraphRequest -Uri "$script:GraphEndpoint/beta/deviceManagement/roleScopeTags?`$select=id,displayName" -Method Get -ErrorAction Stop
        if ($null -eq $tagResponse) { throw 'Microsoft Graph returned an empty response.' }
        foreach ($tag in @($tagResponse.value)) {
            if ($null -eq $tag -or $null -eq $tag.id) { continue }
            $tagName = "$($tag.displayName)"
            if ([string]::IsNullOrWhiteSpace($tagName)) { $tagName = "Unnamed (id: $($tag.id))" }
            $tagLookup["$($tag.id)"] = $tagName
        }
    }
    catch {
        throw "Could not read the role scope tags from Microsoft Graph: $($_.Exception.Message) The scope tag report requires the DeviceManagementRBAC.Read.All permission. Without the tag list, deleted scope tags cannot be told apart from existing ones, so the report was stopped."
    }
    # The built-in Default tag always exists.
    if (-not $tagLookup.ContainsKey('0')) { $tagLookup['0'] = 'Default' }

    # 2. Collect every entity of the Effective inventory. The pre-filter records the
    # entity and rejects it, so the engine never fetches assignments.
    $categories = @(Get-IntuneCategoryDefinition -Audience Effective)
    $entityCache = @{}
    $errors = [System.Collections.Generic.List[object]]::new()
    $skipped = [System.Collections.Generic.List[object]]::new()

    # Optional workloads (Windows 365, Windows Update) are skipped quietly when the
    # tenant is not licensed or the app lacks the permission (403).
    foreach ($optionalCategory in @($categories | Where-Object { $_.OptionalFeature -and $_.Kind -eq 'Entity' })) {
        if ($entityCache.ContainsKey($optionalCategory.EntityType)) { continue }
        $entityCache[$optionalCategory.EntityType] = @(Get-IntuneEntities -EntityType $optionalCategory.EntityType -Quiet -WarningAction SilentlyContinue)
    }

    # The engine only loads assigned apps unless the cache is pre-seeded. Load all apps
    # so unassigned ones are included.
    $mobileAppCategory = $categories | Where-Object { $_.Kind -eq 'MobileApps' } | Select-Object -First 1
    if ($mobileAppCategory) {
        try {
            $appResponse = Invoke-IACGraphRequest -Uri "$script:GraphEndpoint/beta/deviceAppManagement/mobileApps?`$select=id,displayName,roleScopeTagIds" -Method Get -ErrorAction Stop
            $entityCache[$mobileAppCategory.EntityType] = @(@($appResponse.value) | Where-Object { $null -ne $_ })
        }
        catch {
            $errors.Add([PSCustomObject]@{
                    CategoryId  = $mobileAppCategory.Id
                    DisplayName = $mobileAppCategory.DisplayName
                    Message     = $_.Exception.Message
                })
            # Without the pre-seed the engine would silently list assigned apps only.
            $categories = @($categories | Where-Object { $_.Kind -ne 'MobileApps' })
        }
    }

    $collected = [System.Collections.Generic.List[object]]::new()
    $entityPreFilter = {
        param($Entity, $Category)
        $collected.Add([PSCustomObject]@{ Category = $Category; Entity = $Entity })
        return $false
    }.GetNewClosure()

    $scan = Invoke-IntuneCategoryScan -Categories $categories -ProcessEntity { } -EntityPreFilter $entityPreFilter `
        -EntityCache $entityCache -ShowProgress:$ShowProgress -ProgressVerb 'Reading'
    foreach ($scanError in @($scan.Errors)) { $errors.Add($scanError) }
    foreach ($skippedCategory in @($scan.Skipped)) { $skipped.Add($skippedCategory) }

    # Endpoint Security policies come from configurationPolicies or from the legacy
    # deviceManagement/intents set; the single-item URI differs between them.
    # Configuration policy IDs and intent IDs are distinct GUIDs, so the ID decides.
    $intentIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($entityCache.ContainsKey('deviceManagement/intents')) {
        foreach ($intent in @($entityCache['deviceManagement/intents'])) {
            if ($null -ne $intent -and -not [string]::IsNullOrWhiteSpace("$($intent.id)")) { [void]$intentIds.Add("$($intent.id)") }
        }
    }

    # 3. Classify every collected item.
    $rows = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $needsConfirmation = @($collected | Where-Object {
            $entityIds = Get-ScopeTagIdList -InputObject $_.Entity
            $entityIds.Count -eq 0
        }).Count
    if ($ShowProgress -and $needsConfirmation -gt 0) {
        Write-Host "Confirming $needsConfirmation item(s) with an empty scope tag list..." -ForegroundColor Yellow
    }

    foreach ($item in $collected) {
        $entity = $item.Entity
        $category = $item.Category
        $entityId = "$($entity.id)"
        if ([string]::IsNullOrWhiteSpace($entityId)) { continue }
        if (-not $seen.Add("$($category.Id)|$entityId")) { continue }

        $entityName = if ($entity.displayName) { "$($entity.displayName)" } elseif ($entity.name) { "$($entity.name)" } else { $entityId }
        $categoryName = if ($category.Id -eq 'Applications') { 'Application' }
        elseif ($category.ExportCategory) { "$($category.ExportCategory)" }
        else { "$($category.DisplayName)" }

        $scopeTagIds = @(Get-ScopeTagIdList -InputObject $entity)
        $status = $null
        $note = ''

        if ($scopeTagIds.Count -eq 0) {
            $entityHasProperty = Test-ScopeTagProperty -InputObject $entity
            $confirmationUri = Get-ConfirmationUri -EntityType $category.EntityType -Id $entityId -FromIntents ($category.Kind -eq 'EndpointSecurity' -and $intentIds.Contains($entityId))
            $confirmed = $null
            $confirmationFailed = $false
            try {
                $confirmed = Invoke-IACGraphRequest -Uri $confirmationUri -Method Get -ErrorAction Stop
            }
            catch {
                $confirmationFailed = $true
                Write-Verbose "Single-item scope tag lookup failed for '$entityName' ($entityId): $($_.Exception.Message)"
            }

            if ($confirmationFailed) {
                $status = 'NoScopeTag'
                $note = 'Could not verify (single-item lookup failed)'
            }
            else {
                $scopeTagIds = @(Get-ScopeTagIdList -InputObject $confirmed)
                if ($scopeTagIds.Count -gt 0) { $status = $null }
                elseif ((Test-ScopeTagProperty -InputObject $confirmed) -or $entityHasProperty) { $status = 'NoScopeTag' }
                else {
                    $status = 'NotSupported'
                    $note = 'This item type does not expose roleScopeTagIds'
                }
            }
        }

        if ($null -eq $status) {
            $status = if (@($scopeTagIds | Where-Object { -not $tagLookup.ContainsKey($_) }).Count -gt 0) { 'DeletedScopeTag' } else { 'OK' }
        }

        $scopeTagNames = @($scopeTagIds | ForEach-Object {
                if ($tagLookup.ContainsKey($_)) { $tagLookup[$_] } else { "Deleted (id: $_)" }
            })

        $rows.Add([PSCustomObject][ordered]@{
                Category    = $categoryName
                Name        = $entityName
                ID          = $entityId
                ScopeTags   = $scopeTagNames -join ', '
                ScopeTagIds = $scopeTagIds -join ', '
                Status      = $status
                Note        = $note
            })
    }

    $sortedRows = @($rows | Sort-Object -Property Category, Name, ID -Stable)

    # 4. Per-tag summary, including tags without items and deleted ids still referenced.
    $tagCounts = @{}
    $deletedCounts = @{}
    foreach ($row in $sortedRows) {
        foreach ($rowTagId in @($row.ScopeTagIds -split ', ' | Where-Object { $_ } | Select-Object -Unique)) {
            if ($tagLookup.ContainsKey($rowTagId)) { $tagCounts[$rowTagId] = 1 + [int]$tagCounts[$rowTagId] }
            else { $deletedCounts[$rowTagId] = 1 + [int]$deletedCounts[$rowTagId] }
        }
    }
    $idSortKey = { $number = 0; if ([int]::TryParse($_.Id, [ref]$number)) { $number } else { [int]::MaxValue } }
    $tagSummary = @($tagLookup.Keys | ForEach-Object {
            [PSCustomObject]@{ Name = $tagLookup[$_]; Id = "$_"; ItemCount = [int]$tagCounts[$_] }
        } | Sort-Object -Property $idSortKey, Name)
    $deletedSummary = @($deletedCounts.Keys | ForEach-Object {
            [PSCustomObject]@{ Id = "$_"; ItemCount = [int]$deletedCounts[$_] }
        } | Sort-Object -Property $idSortKey, Id)

    return [PSCustomObject]@{
        Rows              = $sortedRows
        Tags              = $tagSummary
        DeletedTags       = $deletedSummary
        NoScopeTagCount   = @($sortedRows | Where-Object Status -eq 'NoScopeTag').Count
        NotSupportedCount = @($sortedRows | Where-Object Status -eq 'NotSupported').Count
        TotalItems        = $sortedRows.Count
        TagLookup         = $tagLookup
        Errors            = $errors
        Skipped           = $skipped
    }
}
