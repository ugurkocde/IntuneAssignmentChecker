function ConvertTo-IACCsvSafeValue {
    [CmdletBinding()]
    param(
        [AllowNull()]
        $Value
    )

    if ($null -eq $Value) { return $null }
    $text = "$Value"
    if ($text -match '^[=+\-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]') { return "'$text" }
    return $text
}
