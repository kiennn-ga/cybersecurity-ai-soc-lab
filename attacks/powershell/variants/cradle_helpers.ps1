# Loaded only by download_cradle.ps1. No execution at import.
function Get-LabCradleBytes {
    param([uri]$Uri)
    $request = [Net.HttpWebRequest]::Create($Uri)
    $request.AllowAutoRedirect = $false
    $request.Proxy = $null
    $request.Timeout = 10000
    $request.ReadWriteTimeout = 10000
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'HTTP status must be 200; redirects refused.' }
        if ($response.ContentLength -gt 65536) { throw 'Payload too large.' }
        $stream = $response.GetResponseStream()
        $buffer = New-Object IO.MemoryStream
        try {
            $bytes = New-Object byte[] 4096
            while (($count = $stream.Read($bytes, 0, $bytes.Length)) -gt 0) {
                $buffer.Write($bytes, 0, $count)
                if ($buffer.Length -gt 65536) { throw 'Payload too large.' }
            }
            return ,$buffer.ToArray()
        } finally { $stream.Dispose(); $buffer.Dispose() }
    } finally { $response.Dispose() }
}
