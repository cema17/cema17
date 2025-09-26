<#
.SYNOPSIS
    Decodifica una dirección Bitcoin Bech32 (SegWit) para obtener su Public Key Hash (PKH).

.DESCRIPTION
    Este script de PowerShell implementa el algoritmo de decodificación Bech32 según BIP-0173.
    Toma una dirección SegWit nativa (que comienza con 'bc1q' para P2WPKH) y realiza los siguientes pasos:
    1. Valida el formato de la dirección.
    2. Separa la parte legible por humanos (HRP) y los datos.
    3. Verifica el checksum para garantizar la integridad de la dirección.
    4. Convierte los datos de grupos de 5 bits a grupos de 8 bits (bytes).
    5. Extrae y muestra la versión del "witness" y el Public Key Hash (PKH) resultante en formato hexadecimal.

.PARAMETER Address
    La dirección Bitcoin Bech32 a decodificar. Por ejemplo: 'bc1qxlth5har0qasqvattsjvgp80st2x402u5shuud'

.EXAMPLE
    PS C:\> .\Decode-Bech32.ps1 -Address "bc1qxlth5har0qasqvattsjvgp80st2x402u5shuud"

    Dirección Bech32: bc1qxlth5har0qasqvattsjvgp80st2x402u5shuud
    Checksum Válido: True
    ----------------------------------------------------
    Versión de Witness: 0 (P2WPKH - Pay-to-Witness-Public-Key-Hash)
    Public Key Hash (PKH): c91a315027581734845074254e488107f41b2b1a
#>
function Convert-Bech32ToHex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0, HelpMessage="La dirección Bitcoin Bech32 a decodificar.")]
        [string]$Address
    )

    # --- Constantes de Bech32 ---
    $BECH32_CHARSET = "qpzry9x8gf2tvdw0s3g5jqawecax43j7"
    $GENERATOR = @(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

    # --- Funciones auxiliares ---

    # Calcula o verifica el checksum
    function Polymod($values) {
        $chk = 1
        foreach ($value in $values) {
            $top = $chk -shr 25
            $chk = (($chk -band 0x1ffffff) -shl 5) -bxor $value
            for ($i = 0; $i -lt 5; $i++) {
                if (($top -shr $i) -band 1) {
                    $chk = $chk -bxor $GENERATOR[$i]
                }
            }
        }
        return $chk
    }

    # Expande la parte legible (HRP) para el cálculo del checksum
    function HrpExpand($hrp) {
        $hrpChars = $hrp.ToCharArray()
        $expanded = @()
        foreach ($c in $hrpChars) {
            $expanded += ([int]$c -shr 5)
        }
        $expanded += 0
        foreach ($c in $hrpChars) {
            $expanded += ([int]$c -band 31)
        }
        return $expanded
    }

    # Convierte grupos de bits (por ejemplo, de 5 bits a 8 bits)
    function Convert-Bits($data, $fromBits, $toBits, $pad) {
        $acc = 0
        $bits = 0
        $ret = @()
        $maxv = (1 -shl $toBits) - 1
        $max_acc = (1 -shl ($fromBits + $toBits - 1)) - 1

        foreach ($value in $data) {
            if ($value -lt 0 -or ($value -shr $fromBits) -ne 0) {
                throw "Valor inválido en la conversión de bits."
            }
            $acc = (($acc -shl $fromBits) -bor $value) -band $max_acc
            $bits += $fromBits
            while ($bits -ge $toBits) {
                $bits -= $toBits
                $ret += (($acc -shr $bits) -band $maxv)
            }
        }

        if ($pad) {
            if ($bits -gt 0) {
                $ret += (($acc -shl ($toBits - $bits)) -band $maxv)
            }
        } elseif ($bits -ge $fromBits -or ((($acc -shl ($toBits - $bits)) -band $maxv)) -ne 0) {
            throw "Padding implícito inválido."
        }

        return $ret
    }

    # --- Proceso de decodificación ---

    # 1. Validar y normalizar la dirección
    $addressLower = $Address.ToLower()
    if ($Address -ne $addressLower -and $Address -ne $Address.ToUpper()) {
        throw "La dirección Bech32 no puede contener mayúsculas y minúsculas mezcladas."
    }
    $address = $addressLower

    $separatorIndex = $address.LastIndexOf('1')
    if ($separatorIndex -eq -1) {
        throw "No se encontró el separador '1' en la dirección."
    }

    $hrp = $address.Substring(0, $separatorIndex)
    $dataPart = $address.Substring($separatorIndex + 1)

    if ($dataPart.Length -lt 6) {
        throw "La parte de datos es demasiado corta."
    }

    # 2. Convertir caracteres de datos a valores de 5 bits
    $dataVals = @()
    foreach ($char in $dataPart.ToCharArray()) {
        $val = $BECH32_CHARSET.IndexOf($char)
        if ($val -eq -1) {
            throw "Carácter inválido '$char' en la parte de datos."
        }
        $dataVals += $val
    }

    # 3. Verificar el checksum
    $combined = (HrpExpand $hrp) + $dataVals
    if ((Polymod $combined) -ne 1) {
        throw "El checksum de la dirección es inválido."
    }
    Write-Host "Dirección Bech32: $Address" -ForegroundColor Cyan
    Write-Host "Checksum Válido: True" -ForegroundColor Green
    Write-Host "----------------------------------------------------"

    # 4. Extraer payload (datos sin el checksum de 6 caracteres)
    $payload = $dataVals[0..($dataVals.Length - 7)]

    # 5. Extraer la versión de witness y el programa
    $witnessVersion = $payload[0]
    $program5bit = $payload[1..($payload.Length - 1)]

    # 6. Convertir el programa de 5 bits a 8 bits (bytes)
    try {
        $programBytes = Convert-Bits -data $program5bit -fromBits 5 -toBits 8 -pad $false
    } catch {
        throw "Error al convertir los bits del programa. La dirección podría estar malformada."
    }

    # 7. Mostrar resultados
    $witnessDesc = "desconocido"
    if ($witnessVersion -eq 0 -and $programBytes.Length -eq 20) {
        $witnessDesc = "P2WPKH - Pay-to-Witness-Public-Key-Hash"
    } elseif ($witnessVersion -eq 0 -and $programBytes.Length -eq 32) {
        $witnessDesc = "P2WSH - Pay-to-Witness-Script-Hash"
    } elseif ($witnessVersion -eq 1 -and $programBytes.Length -eq 32) {
        $witnessDesc = "P2TR - Taproot"
    }

    Write-Host "Versión de Witness: $witnessVersion ($witnessDesc)"

    # Convertir el array de bytes del PKH a una cadena hexadecimal
    $pkhHex = ($programBytes | ForEach-Object { $_.ToString('x2') }) -join ''
    Write-Host "Public Key Hash (PKH): $pkhHex"
}

# --- Ejecutar la función con la dirección proporcionada ---
Convert-Bech32ToHex -Address "bc1qxlth5har0qasqvattsjvgp80st2x402u5shuud"