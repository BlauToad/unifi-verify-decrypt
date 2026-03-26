param(
    [Parameter(Mandatory = $true)]
    [string]$File,

    [Parameter(Mandatory = $true)]
    [string]$Password,

    [Parameter(Mandatory = $false)]
    [string]$OutFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
    throw "File not found: $File"
}

# App-compatible key/IV derivation:
# md5 = MD5(password) as lowercase hex
# key = UTF8((password + md5).Substring(0, 16))
# iv  = UTF8(md5.Substring(0, 16))
$md5 = [System.Security.Cryptography.MD5]::Create()
$passwordBytes = [Text.Encoding]::UTF8.GetBytes($Password)
$hashBytes = $md5.ComputeHash($passwordBytes)
$hashHex = -join ($hashBytes | ForEach-Object { $_.ToString("x2") })

$keyMaterial = $Password + $hashHex
if ($keyMaterial.Length -lt 16) {
    throw "Derived key material is too short. Use a password with at least 1 character."
}

$key = [Text.Encoding]::UTF8.GetBytes($keyMaterial.Substring(0, 16))
$iv = [Text.Encoding]::UTF8.GetBytes($hashHex.Substring(0, 16))
$cipherBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $File))

$aes = [System.Security.Cryptography.Aes]::Create()
$aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
$aes.Key = $key
$aes.IV = $iv

try {
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $plainBytes = $aes.CreateDecryptor().TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
} catch {
    # Fallback for truncated samples where padding cannot be validated.
    if (($cipherBytes.Length % 16) -ne 0) {
        throw "Decryption failed. Ciphertext length is not a multiple of 16 bytes. Original error: $($_.Exception.Message)"
    }
    try {
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $plainBytes = $aes.CreateDecryptor().TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
        Write-Warning "PKCS7 padding check failed. Used raw block decryption fallback (output may be partial)."
    } catch {
        throw "Decryption failed. Password may be wrong or file may be corrupted. Original error: $($_.Exception.Message)"
    }
}

$plainText = [Text.Encoding]::UTF8.GetString($plainBytes)

if ($OutFile) {
    [IO.File]::WriteAllText($OutFile, $plainText, [Text.Encoding]::UTF8)
    Write-Host "Decryption successful. Output saved to: $OutFile"
} else {
    Write-Host "Decryption successful. Output:"
    Write-Output $plainText
}
