function ConvertTo-IACConsoleSafeText {
    [CmdletBinding()]
    param(
        [AllowNull()]
        $Value
    )

    if ($null -eq $Value) { return $null }
    # Tenant-controlled text must not carry terminal escape sequences or other control characters
    return ("$Value" -replace '\p{Cc}', '?')
}
