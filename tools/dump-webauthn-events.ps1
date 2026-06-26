Get-WinEvent -LogName 'Microsoft-Windows-WebAuthN/Operational' -MaxEvents 80 -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated |
    ForEach-Object {
        "$($_.TimeCreated)  Id=$($_.Id)  $($_.LevelDisplayName)"
        $_.Message
        "----"
    }
