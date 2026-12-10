function Export-ResultsIfRequested {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [System.Collections.ArrayList]$ExportData,
        [string]$DefaultFileName,
        [switch]$ForceExport,
        [string]$CustomExportPath,
        [switch]$ExportToCSV,
        [switch]$ParameterMode,
        [switch]$PassThruCsvPath
    )

    if ($ForceExport -or $ExportToCSV) {
        $exportPath = if ($CustomExportPath) {
            $CustomExportPath
        }
        else {
            Show-SaveFileDialog -DefaultFileName $DefaultFileName
        }

        if ($exportPath) {
            Export-PolicyData -ExportData $ExportData -FilePath $exportPath -PassThruCsvPath:$PassThruCsvPath
        }
    }
    elseif (-not $ParameterMode) {
        $export = Read-Host "`nWould you like to export the results to CSV? (y/n)"
        if ($export -match '^[Yy]') {
            $exportPath = Show-SaveFileDialog -DefaultFileName $DefaultFileName
            if ($exportPath) {
                Export-PolicyData -ExportData $ExportData -FilePath $exportPath -PassThruCsvPath:$PassThruCsvPath
            }
        }
    }
}
