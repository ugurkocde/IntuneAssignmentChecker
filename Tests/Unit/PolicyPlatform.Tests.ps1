BeforeAll {
    $moduleRoot = Join-Path $PSScriptRoot '../../Module/IntuneAssignmentChecker'
    $modulePrivate = Join-Path $moduleRoot 'Private'

    . (Join-Path $modulePrivate 'Get-PolicyPlatform.ps1')
    . (Join-Path $modulePrivate 'Test-PlatformCompatibility.ps1')
    . (Join-Path $modulePrivate 'Test-AppPlatformCompatibility.ps1')
}

Describe 'Get-PolicyPlatform' {
    It 'returns <Expected> for a policy without a type whose platforms are "<Platforms>"' -TestCases @(
        @{ Platforms = 'windows10'; Expected = 'Windows' }
        @{ Platforms = 'windows10X'; Expected = 'Windows' }
        @{ Platforms = 'macOS'; Expected = 'macOS' }
        @{ Platforms = 'iOS'; Expected = 'iOS/iPadOS' }
        @{ Platforms = 'linux'; Expected = 'Linux' }
        @{ Platforms = 'android'; Expected = 'Android' }
        @{ Platforms = 'androidEnterprise'; Expected = 'Android Enterprise' }
        @{ Platforms = 'aosp'; Expected = 'Android (AOSP)' }
        @{ Platforms = 'visionOS'; Expected = 'visionOS' }
        @{ Platforms = 'windows10,macOS'; Expected = 'Windows, macOS' }
        @{ Platforms = @('iOS', 'macOS'); Expected = 'iOS/iPadOS, macOS' }
        @{ Platforms = 'none'; Expected = 'Unknown' }
        @{ Platforms = $null; Expected = 'Unknown' }
    ) {
        param($Platforms, $Expected)
        Get-PolicyPlatform -Policy ([PSCustomObject]@{ id = 'p1'; platforms = $Platforms }) | Should -BeExactly $Expected
    }

    It 'does not read platforms from a policy whose type already says it' {
        Set-StrictMode -Version Latest
        $policy = [PSCustomObject]@{ id = 'p1'; '@odata.type' = '#microsoft.graph.iosCompliancePolicy' }

        Get-PolicyPlatform -Policy $policy | Should -BeExactly 'iOS/iPadOS'
    }
}

Describe 'Test-AppPlatformCompatibility' {
    It 'matches a <AppType> app to a device recorded as "<OS>": <Expected>' -TestCases @(
        @{ OS = 'MacMDM'; AppType = 'macOSPkgApp'; Expected = $true }
        @{ OS = 'MacMDM'; AppType = 'macOsVppApp'; Expected = $true }
        @{ OS = 'MacMDM'; AppType = 'win32LobApp'; Expected = $false }
        @{ OS = 'MacMDM'; AppType = 'webApp'; Expected = $true }
        @{ OS = 'IPhone'; AppType = 'iosVppApp'; Expected = $true }
        @{ OS = 'IPhone'; AppType = 'macOSPkgApp'; Expected = $false }
        @{ OS = 'AndroidForWork'; AppType = 'androidManagedStoreApp'; Expected = $true }
        @{ OS = 'Windows'; AppType = 'win32LobApp'; Expected = $true }
        @{ OS = 'SomethingNew'; AppType = 'win32LobApp'; Expected = $true }
    ) {
        param($OS, $AppType, $Expected)
        $app = [PSCustomObject]@{ id = 'app-1'; '@odata.type' = "#microsoft.graph.$AppType" }

        Test-AppPlatformCompatibility -DeviceOS $OS -App $app | Should -Be $Expected
    }
}

Describe 'Test-PlatformCompatibility' {
    It 'matches a <Type> policy to a device recorded as "<OS>": <Expected>' -TestCases @(
        @{ OS = 'MacMDM'; Type = 'macOSCompliancePolicy'; Expected = $true }
        @{ OS = 'MacMDM'; Type = 'windows10CompliancePolicy'; Expected = $false }
        @{ OS = 'IPad'; Type = 'iosCompliancePolicy'; Expected = $true }
        @{ OS = 'IPad'; Type = 'macOSCompliancePolicy'; Expected = $false }
        @{ OS = 'AndroidForWork'; Type = 'androidWorkProfileCompliancePolicy'; Expected = $true }
        @{ OS = 'SomethingNew'; Type = 'windows10CompliancePolicy'; Expected = $true }
    ) {
        param($OS, $Type, $Expected)
        $policy = [PSCustomObject]@{ id = 'p1'; '@odata.type' = "#microsoft.graph.$Type" }

        Test-PlatformCompatibility -DeviceOS $OS -Policy $policy | Should -Be $Expected
    }
}
