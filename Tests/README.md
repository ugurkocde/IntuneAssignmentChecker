# IntuneAssignmentChecker Tests

Three layers, matched to actual risk.

## Layer 1: Unit and contract tests (`Tests/Unit/`)

Pure-logic Pester tests for the private helpers. No Graph calls, no auth, no
network. The full suite normally completes in under a minute.

**What it covers:**
- `Format-AssignmentFilter` - filter string formatting across include/exclude/none/unknown
- `Format-AssignmentSummaryLine` - summary line composition with and without filters
- `Get-AllTargetReason` - All Users / All Devices match resolution with filter suffix
- `Resolve-AssignmentReason` - inclusion/exclusion precedence, filter propagation
- `Get-GroupAssignmentReasons` - direct vs inherited vs excluded with filter info
- `Resolve-SimulatedAssignmentDelta` - new/lost/conflict detection against
  filter-suffixed status strings
- `Add-ExportData` - regex extraction of FilterName and FilterType from
  AssignmentReason into dedicated CSV columns
- Permission configuration - verifies the registration script, runtime check,
  and README use the least-privilege `GroupMember.Read.All` application role
- Group membership Graph helpers - verifies the transitive group membership
  endpoint and pagination behavior
- Graph transport fixtures - verify beta paging plus structured 400, 403, 429,
  and 5xx handling, retry limits, throttling delays, and output contracts
  using `Tests/Fixtures/GraphTransport.json`
- `Search-IntuneSettingDeep` - mocked Graph coverage of paging, friendly names,
  choice labels, Base64 XML/plist decoding, XML entity safety, secret redaction,
  CSV safety, malformed payloads, empty results, API failures, and menu routing
- `Get-IntuneConditionalAccessAssignment` - mocked Graph coverage of direct,
  parent-group and All users matches, exclusion precedence, state and control
  labels, group lookup, permission errors, CSV safety, and menu routing, plus
  the Conditional Access section of `Get-IntuneGroupAssignment` (progress step,
  wording, export rows, a single policy read per run, and the refused-request path)

**Why these tests matter:** most regressions in this codebase are string-format
changes that slip past static analysis. Unit tests at this layer catch them.

The MCP parity fixture in `Tests/Parity/assignment-parity.v1.json` is generated
from the PowerShell normalization helpers by `Export-McpParityFixtures.ps1`.
Its unit test regenerates the canonical content (normalizing only CRLF to LF),
so behavior changes cannot silently leave the TypeScript reference contract
stale on any supported runner operating system.

When the MCP GitHub repository is available, set the repository Actions variable
`IAC_MCP_REPOSITORY` to its `owner/name`. The `MCP parity gate` workflow then
checks every relevant PowerShell PR and push against the TypeScript MCP. Private
MCP repositories also require the `IAC_MCP_REPOSITORY_TOKEN` secret with read
access. This creates a release gate: update the MCP compatibly first, then merge
the PowerShell behavior change.

### Run locally

```powershell
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser
Invoke-Pester ./Tests/Unit
```

### CI

Runs automatically on push and PR to `main` when any file under `Module/` or
`Tests/` changes. Matrix is Ubuntu / Windows / macOS, all on PowerShell 7.
See `.github/workflows/pester.yml`.

## Layer 2: Release package tests (`Tests/Release/`)

The release suite validates the module manifest, version and release notes,
declared package files, the one-to-one mapping between `Public/*.ps1` and
`FunctionsToExport`, and the commands/alias exposed by an actual package-path
import. CI runs this as a separate Ubuntu gate after installing the declared
Microsoft Graph dependency. The PowerShell Gallery workflow repeats unit,
package, and PSScriptAnalyzer gates before publishing, and release tags must
match `ModuleVersion` exactly.

### Run locally

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Invoke-Pester ./Tests/Release
```

## Layer 3: Smoke test (`Tests/Smoke/Run-Smoke.ps1`)

Read-only live Graph calls against a real tenant. Run manually by the
maintainer before tagging a release. Catches broken Graph URLs, missing
parameters, and wiring bugs that the unit layer cannot see.

**This is not a regression suite.** It is a fast go / no-go check. The
unit tests are the safety net; the smoke test is the final look before
shipping.

### Run

Interactive auth:

```powershell
./Tests/Smoke/Run-Smoke.ps1 -TestUpn user@contoso.com -TestGroupName 'Marketing Team'
```

App-based auth:

```powershell
./Tests/Smoke/Run-Smoke.ps1 `
    -AppId                $env:IAC_TEST_APPID `
    -TenantId             $env:IAC_TEST_TENANTID `
    -CertificateThumbprint $env:IAC_TEST_CERT `
    -TestUpn              $env:IAC_TEST_UPN `
    -TestGroupName        $env:IAC_TEST_GROUP
```

### What it checks

- `Connect-IntuneAssignmentChecker` succeeds and populates the internal
  assignment-filter lookup.
- `Get-IntuneAllPolicies` returns non-empty data.
- `Get-IntuneAllUsersAssignment`, `Get-IntuneAllDevicesAssignment`,
  `Get-IntuneUnassignedPolicy`, `Get-IntuneEmptyGroup`,
  `Get-IntuneFailedAssignment` run without throwing. Empty results are
  allowed because a tenant may legitimately have none.
- `Get-IntuneUserAssignment -UserPrincipalNames <TestUpn>` runs (skipped
  if `-TestUpn` is not provided).
- `Get-IntuneGroupAssignment -GroupNames <TestGroupName>` runs (skipped
  if `-TestGroupName` is not provided).
- `Search-IntunePolicy` and `Search-IntuneSetting` run without throwing.
- `New-IntuneHTMLReport` produces a non-empty HTML file that contains a
  `Filter` column header.

Exit code 0 on success, 1 on any failure (skips do not fail the run).

### What "100% pass" means

A pass means every exercised cmdlet ran without error and returned
something non-null where required. It does **not** guarantee that every
feature is semantically correct on your tenant - some features are only
testable with specific licenses, specific data (assignment filters, empty
groups, Cloud PC, failed assignments) or specific tenant shape. If your
tenant lacks those, the relevant cmdlets are still invoked but will
legitimately return empty results. Use the unit tests to verify logic
and the smoke test to verify wiring.
