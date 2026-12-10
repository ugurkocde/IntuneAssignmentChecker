function Export-PolicyData {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.ArrayList]$ExportData,
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter()]
        [switch]$PassThruCsvPath
    )

    # Neutralize spreadsheet formula prefixes in copies; the caller's objects are left untouched
    $safeRows = @(foreach ($row in $ExportData) {
            $safe = [ordered]@{}
            foreach ($property in $row.PSObject.Properties) {
                $safe[$property.Name] = ConvertTo-IACCsvSafeValue $property.Value
            }
            [PSCustomObject]$safe
        })

    if ($safeRows.Count -eq 0) {
        Write-Host "No results to export." -ForegroundColor Yellow
        return
    }

    $extension = [System.IO.Path]::GetExtension($FilePath).ToLower()
    # A caller using the returned path needs the export to use that exact filename.
    $csvPathParameter = if ($PassThruCsvPath) { 'LiteralPath' } else { 'Path' }
    $csvParameters = @{ $csvPathParameter = $FilePath }

    if ($extension -eq '.xlsx') {
        # Check if ImportExcel module is installed
        if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
            Write-Host "The ImportExcel module is required for Excel export. Would you like to install it? (y/n)" -ForegroundColor Yellow
            $install = Read-Host
            if ($install -match '^[Yy]') {
                try {
                    Install-Module -Name ImportExcel -Force -Scope CurrentUser
                    Write-Host "ImportExcel module installed successfully." -ForegroundColor Green
                }
                catch {
                    Write-Host "Failed to install ImportExcel module. Falling back to CSV export." -ForegroundColor Red
                    $FilePath = [System.IO.Path]::ChangeExtension($FilePath, '.csv')
                    $csvParameters[$csvPathParameter] = $FilePath
                    $safeRows | Export-Csv @csvParameters -NoTypeInformation
                    Write-Host "Results exported to $FilePath" -ForegroundColor Green
                    if ($PassThruCsvPath) { return $FilePath }
                    return
                }
            }
            else {
                Write-Host "Falling back to CSV export." -ForegroundColor Yellow
                $FilePath = [System.IO.Path]::ChangeExtension($FilePath, '.csv')
                $csvParameters[$csvPathParameter] = $FilePath
                $safeRows | Export-Csv @csvParameters -NoTypeInformation
                Write-Host "Results exported to $FilePath" -ForegroundColor Green
                if ($PassThruCsvPath) { return $FilePath }
                return
            }
        }

        try {
            $safeRows | Export-Excel -Path $FilePath -AutoSize -AutoFilter -WorksheetName "Intune Assignments" -TableName "IntuneAssignments"
            Write-Host "Results exported to $FilePath" -ForegroundColor Green
        }
        catch {
            Write-Host "Failed to export to Excel. Falling back to CSV export." -ForegroundColor Red
            $FilePath = [System.IO.Path]::ChangeExtension($FilePath, '.csv')
            $csvParameters[$csvPathParameter] = $FilePath
            $safeRows | Export-Csv @csvParameters -NoTypeInformation
            Write-Host "Results exported to $FilePath" -ForegroundColor Green
            if ($PassThruCsvPath) { return $FilePath }
        }
    }
    else {
        $safeRows | Export-Csv @csvParameters -NoTypeInformation
        Write-Host "Results exported to $FilePath" -ForegroundColor Green
        if ($PassThruCsvPath) { return $FilePath }
    }
}
