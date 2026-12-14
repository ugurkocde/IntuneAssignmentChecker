#Requires -Version 7.0
#Requires -Modules Microsoft.Graph.Authentication

# Fail fast outside FullLanguage mode (issue #148). Keep this block free of casts,
# object construction and .NET method calls: it must run under ConstrainedLanguage.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw ("IntuneAssignmentChecker requires PowerShell FullLanguage mode, but this module is running in '" + $ExecutionContext.SessionState.LanguageMode + "' mode. " +
        'This usually means App Control for Business (WDAC) or AppLocker is enforcing script restrictions. ' +
        'Ask your administrator to allow the module in the application control policy (for example, by signing it with a trusted code-signing certificate or adding a publisher or file hash rule) so it runs in FullLanguage, or run it from a management workstation without script enforcement. ' +
        'See https://github.com/ugurkocde/IntuneAssignmentChecker#constrained-language-mode')
}

# Module-scoped variables (set by Connect-IntuneAssignmentChecker)
$script:ConnectionSetupIncomplete = $false
$script:GraphEndpoint = $null
$script:GraphEnvironment = $null
$script:CurrentTenantId = $null
$script:CurrentTenantName = $null
$script:CurrentUserUPN = $null
$script:TemplateIdToFamilyCache = $null
$script:ScopeTagLookup = $null
$script:IntentTemplateSubtypeToFamily = @{
    'antivirus'                       = 'endpointSecurityAntivirus'
    'diskEncryption'                  = 'endpointSecurityDiskEncryption'
    'firewall'                        = 'endpointSecurityFirewall'
    'endpointDetectionAndResponse'    = 'endpointSecurityEndpointDetectionAndResponse'
    'endpointDetectionReponse'        = 'endpointSecurityEndpointDetectionAndResponse' # Graph's own (misspelled) enum value
    'attackSurfaceReduction'          = 'endpointSecurityAttackSurfaceReduction'
    'accountProtection'               = 'endpointSecurityAccountProtection'
}

# Required Microsoft Graph permissions (shared by Connect-IntuneAssignmentChecker and Switch-Tenant)
$script:RequiredPermissions = @(
    @{ Permission = "User.Read.All";                         Reason = "Required to read user profile information and check group memberships" }
    @{ Permission = "GroupMember.Read.All";                  Reason = "Required to read group memberships and basic group properties" }
    @{ Permission = "DeviceManagementConfiguration.Read.All"; Reason = "Allows reading Intune device configuration policies and their assignments" }
    @{ Permission = "DeviceManagementApps.Read.All";         Reason = "Necessary to read mobile app management policies and app configurations" }
    @{ Permission = "DeviceManagementManagedDevices.Read.All"; Reason = "Required to read managed device information and compliance policies" }
    @{ Permission = "Device.Read.All";                       Reason = "Needed to read device information from Entra ID" }
    @{ Permission = "DeviceManagementScripts.Read.All";      Reason = "Needed to read device management and health scripts" }
    @{ Permission = "CloudPC.Read.All";                      Reason = "Required to read Windows 365 Cloud PC provisioning policies and settings (optional if W365 not licensed)" }
    @{ Permission = "DeviceManagementRBAC.Read.All";         Reason = "Required to read role scope tags for scope tag display and filtering" }
    @{ Permission = "Policy.Read.All";                       Reason = "Required to read Conditional Access policies for the Conditional Access group check (optional if you do not use it)" }
)

# Dot-source all private functions
$Private = @(Get-ChildItem -Path "$PSScriptRoot/Private/*.ps1" -ErrorAction SilentlyContinue)
foreach ($file in $Private) {
    try { . $file.FullName }
    catch { Write-Error "Failed to load $($file.FullName): $_" }
}

# Dot-source all public functions
$Public = @(Get-ChildItem -Path "$PSScriptRoot/Public/*.ps1" -ErrorAction SilentlyContinue)
foreach ($file in $Public) {
    try { . $file.FullName }
    catch { Write-Error "Failed to load $($file.FullName): $_" }
}

# Create alias for interactive mode
New-Alias -Name 'IntuneAssignmentChecker' -Value 'Invoke-IntuneAssignmentChecker' -Force

# Export public functions and alias
Export-ModuleMember -Function $Public.BaseName -Alias 'IntuneAssignmentChecker'
