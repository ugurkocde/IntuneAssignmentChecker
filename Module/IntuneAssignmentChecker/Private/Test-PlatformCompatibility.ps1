function Test-PlatformCompatibility {
    [CmdletBinding()]
    param (
        [string]$DeviceOS,
        [PSObject]$Policy
    )

    # If device OS unknown, include everything (conservative)
    if ([string]::IsNullOrWhiteSpace($DeviceOS)) { return $true }

    $policyPlatform = Get-PolicyPlatform -Policy $Policy

    # If platform can't be determined, include (conservative)
    if ($policyPlatform -in @("Unknown", "Multi-Platform", "Settings Catalog")) {
        return $true
    }

    # Entra records enrolled devices as MacMDM, IPhone, IPad, AndroidForWork and similar,
    # so the device OS is matched by pattern below.

    # Handle Settings Catalog comma-separated platforms (e.g. "Windows, macOS")
    if ($policyPlatform -match ',') {
        $platforms = ($policyPlatform -split ',').Trim().ToLower()
        switch -Regex ($DeviceOS) {
            "^Windows$" { return [bool]($platforms | Where-Object { $_ -match "windows" }) }
            "^(iOS|iPadOS|iPhone|iPad)$" { return [bool]($platforms | Where-Object { $_ -match "ios" }) }
            "^mac" { return [bool]($platforms | Where-Object { $_ -match "macos" }) }
            "^Android" { return [bool]($platforms | Where-Object { $_ -match "android" }) }
            "^Linux" { return [bool]($platforms | Where-Object { $_ -match "linux" }) }
            default { return $true }
        }
    }

    # Single platform string matching
    switch -Regex ($DeviceOS) {
        "^Windows$" { return $policyPlatform -match "^Windows" }
        "^(iOS|iPadOS|iPhone|iPad)$" { return $policyPlatform -match "iOS|iPadOS" }
        "^mac" { return $policyPlatform -eq "macOS" }
        "^Android" { return $policyPlatform -match "^Android" }
        "^Linux" { return $policyPlatform -match "Linux" }
        default { return $true }
    }
}
