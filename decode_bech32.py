# -*- coding: utf-8 -*-

"""
Este script de Python implementa el algoritmo de decodificación Bech32 según BIP-0173.
Toma una dirección SegWit nativa (que comienza con 'bc1') y realiza los siguientes pasos:
1. Valida el formato de la dirección.
2. Separa la parte legible por humanos (HRP) y los datos.
3. Verifica el checksum para garantizar la integridad de la dirección.
4. Convierte los datos de grupos de 5 bits a grupos de 8 bits (bytes).
5. Extrae y muestra la versión del "witness" y el Public Key Hash (PKH) resultante en formato hexadecimal.
"""

# --- Constantes de Bech32 ---
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

def bech32_polymod(values):
    """Cálculo interno del checksum de Bech32."""
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= GENERATOR[i]
    return chk

def bech32_hrp_expand(hrp):
    """Expande la parte legible por humanos (HRP) para el cálculo del checksum."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def convert_bits(data, from_bits, to_bits, pad=True):
    """
    Realiza la conversión de base de bits en un array de datos.
    Por ejemplo, de 5 bits a 8 bits.
    """
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            raise ValueError("Valor inválido en la conversión de bits.")
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)

    if pad:
        if bits:
            ret.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        raise ValueError("Padding implícito inválido.")

    return ret

def decode_bech32(address):
    """
    Decodifica una dirección Bech32 y devuelve el HRP, la versión de witness y el PKH.
    """
    # 1. Validar y normalizar la dirección
    if any(c.islower() for c in address) and any(c.isupper() for c in address):
        raise ValueError("La dirección Bech32 no puede contener mayúsculas y minúsculas mezcladas.")
    address = address.lower()

    separator_index = address.rfind('1')
    if separator_index == -1:
        raise ValueError("No se encontró el separador '1' en la dirección.")

    hrp = address[:separator_index]
    data_part = address[separator_index+1:]

    if len(data_part) < 6:
        raise ValueError("La parte de datos es demasiado corta.")

    # 2. Convertir caracteres de datos a valores de 5 bits
    data_vals = []
    for char in data_part:
        val = BECH32_CHARSET.find(char)
        if val == -1:
            raise ValueError(f"Carácter inválido '{char}' en la parte de datos.")
        data_vals.append(val)

    # 3. Verificar el checksum
    combined = bech32_hrp_expand(hrp) + data_vals
    if bech32_polymod(combined) != 1:
        raise ValueError("El checksum de la dirección es inválido.")

    print("Dirección Bech32:", address)
    print("Checksum Válido: True")
    print("----------------------------------------------------")

    # 4. Extraer payload (datos sin el checksum de 6 caracteres)
    payload = data_vals[:-6]

    # 5. Extraer la versión de witness y el programa
    witness_version = payload[0]
    program_5bit = payload[1:]

    # 6. Convertir el programa de 5 bits a 8 bits (bytes)
    try:
        program_bytes = convert_bits(program_5bit, 5, 8, pad=False)
    except ValueError as e:
        raise ValueError(f"Error al convertir los bits del programa: {e}")

    # 7. Determinar el tipo de dirección
    witness_desc = "desconocido"
    if witness_version == 0 and len(program_bytes) == 20:
        witness_desc = "P2WPKH - Pay-to-Witness-Public-Key-Hash"
    elif witness_version == 0 and len(program_bytes) == 32:
        witness_desc = "P2WSH - Pay-to-Witness-Script-Hash"
    elif witness_version == 1 and len(program_bytes) == 32:
        witness_desc = "P2TR - Taproot"

    print(f"Versión de Witness: {witness_version} ({witness_desc})")

    # Convertir el array de bytes del PKH a una cadena hexadecimal
    pkh_hex = bytes(program_bytes).hex()
    print(f"Public Key Hash (PKH): {pkh_hex}")

    return hrp, witness_version, pkh_hex

# --- Ejecutar la función con la dirección proporcionada ---
if __name__ == "__main__":
    # Usando la dirección original proporcionada por el usuario.
    btc_address = "bc1qxlth5har0qasqvattsjvgp80st2x402u5shuud"

    print(f"Intentando decodificar la dirección: {btc_address}\n")
    try:
        decode_bech32(btc_address)
    except ValueError as e:
        print(f"Error al decodificar la dirección: {e}")