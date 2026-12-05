#!/usr/bin/env python3
"""
Лабораторна робота №4: Шифрування файлів і формування коду автентичності
повідомлення (CBC-MAC) на основі симетричного блокового шифру DES.
Власна реалізація ядра DES (перестановки, S-блоки, розклад ключів, мережа Фейстеля),
режиму CBC, доповнення PKCS#7 та сценарію Encrypt-then-MAC.
"""

import sys
import os
import secrets
import getpass

# Початкова перестановка (Initial Permutation - IP)
IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
]

# Кінцева перестановка (Final Permutation - IP^-1)
IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41,  9, 49, 17, 57, 25
]

# Таблиця розширення (Expansion - E: 32 -> 48 бітів)
E_TABLE = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1
]

# Перестановка P (32 -> 32 біти)
P_TABLE = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25
]

# Перестановка ключа PC-1 (64 -> 56 бітів)
PC1 = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4
]

# Стискаюча перестановка ключа PC-2 (56 -> 48 бітів)
PC2 = [
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
]

SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

S_BOXES = [
    [
        [14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
        [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
        [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
        [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13]
    ],
    [
        [15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
        [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
        [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
        [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9]
    ],
    [
        [10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
        [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
        [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
        [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12]
    ],
    [
        [ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
        [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
        [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
        [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14]
    ],
    [
        [ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
        [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
        [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
        [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3]
    ],
    [
        [12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
        [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
        [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
        [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13]
    ],
    [
        [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
        [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
        [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
        [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12]
    ],
    [
        [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
        [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
        [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
        [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11]
    ]
]

WEAK_KEYS = {
    bytes.fromhex("0101010101010101"),
    bytes.fromhex("FEFEFEFEFEFEFEFE"),
    bytes.fromhex("E0E0E0E0F1F1F1F1"),
    bytes.fromhex("1F1F1F1F0E0E0E0E"),
}

SEMI_WEAK_KEYS = {
    bytes.fromhex("01FE01FE01FE01FE"), bytes.fromhex("FE01FE01FE01FE01"),
    bytes.fromhex("1FE01FE00EF10EF1"), bytes.fromhex("E01FE01FF10EF10E"),
    bytes.fromhex("01E001E001F101F1"), bytes.fromhex("E001E001F101F101"),
    bytes.fromhex("1FFE1FFE0EFE0EFE"), bytes.fromhex("FE1FFE1FFE0EFE0E"),
    bytes.fromhex("011F011F010E010E"), bytes.fromhex("1F011F010E010E01"),
    bytes.fromhex("E0FEE0FEF1FEF1FE"), bytes.fromhex("FEE0FEE0FEF1FEF1"),
}


def bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def bits_to_hex(bits: list[int]) -> str:
    return bits_to_bytes(bits).hex().upper()


def permute(bits: list[int], table: list[int]) -> list[int]:
    return [bits[idx - 1] for idx in table]


def left_shift(bits: list[int], n: int) -> list[int]:
    return bits[n:] + bits[:n]


def xor_bits(a: list[int], b: list[int]) -> list[int]:
    return [x ^ y for x, y in zip(a, b)]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def validate_and_parse_key(key_hex: str, allow_weak: bool = False, check_parity: bool = True) -> bytes:
    cleaned = key_hex.strip()
    if len(cleaned) != 16:
        raise ValueError(f"Ключ має містити рівно 16 hex-символів (отримано {len(cleaned)}).")
    try:
        key_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("Ключ містить недопустимі шістнадцяткові символи.") from exc

    if check_parity:
        for idx, b in enumerate(key_bytes):
            ones_count = bin(b).count("1")
            if ones_count % 2 == 0:
                raise ValueError(
                    f"Порушення непарної парності у байті #{idx + 1} (0x{b:02X}): "
                    f"кількість одиничних бітів = {ones_count} (має бути непарною)."
                )

    if not allow_weak:
        if key_bytes in WEAK_KEYS:
            raise ValueError(f"Ключ {cleaned.upper()} є одним із 4 слабких ключів DES і відхилений.")
        if key_bytes in SEMI_WEAK_KEYS:
            raise ValueError(f"Ключ {cleaned.upper()} є одним із 12 напівслабких ключів DES і відхилений.")

    return key_bytes


def generate_round_keys(key_bytes: bytes) -> list[list[int]]:
    key_bits = bytes_to_bits(key_bytes)
    key_56 = permute(key_bits, PC1)
    C = key_56[:28]
    D = key_56[28:]

    round_keys = []
    for shift in SHIFT_SCHEDULE:
        C = left_shift(C, shift)
        D = left_shift(D, shift)
        K_i = permute(C + D, PC2)
        round_keys.append(K_i)
    return round_keys


def feistel_function(R: list[int], K_i: list[int]) -> list[int]:
    expanded = permute(R, E_TABLE)
    xored = xor_bits(expanded, K_i)

    s_output = []
    for box_idx in range(8):
        chunk = xored[box_idx * 6:(box_idx + 1) * 6]
        row = (chunk[0] << 1) | chunk[5]
        col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
        val = S_BOXES[box_idx][row][col]
        for bit_pos in range(3, -1, -1):
            s_output.append((val >> bit_pos) & 1)

    return permute(s_output, P_TABLE)


def des_process_block(block: bytes, round_keys: list[list[int]], decrypt: bool = False, trace: bool = False):
    if len(block) != 8:
        raise ValueError("Розмір блока DES має становити рівно 8 байтів.")

    bits = bytes_to_bits(block)
    perm_bits = permute(bits, IP)
    L = perm_bits[:32]
    R = perm_bits[32:]

    keys = list(reversed(round_keys)) if decrypt else round_keys
    rounds_trace = []

    for r_idx in range(16):
        prev_L = L
        L = R
        f_res = feistel_function(R, keys[r_idx])
        R = xor_bits(prev_L, f_res)
        if trace:
            rounds_trace.append({
                "round": r_idx + 1,
                "K": bits_to_hex(keys[r_idx]),
                "L": bits_to_hex(L),
                "R": bits_to_hex(R),
            })

    pre_output = R + L
    final_bits = permute(pre_output, IP_INV)
    result = bits_to_bytes(final_bits)
    if trace:
        return result, rounds_trace
    return result


def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 8) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Некоректна довжина розшифрованих даних для зняття PKCS#7.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Некоректне значення байта доповнення PKCS#7.")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Пошкоджене доповнення PKCS#7 (байтові значення не збігаються).")
    return data[:-pad_len]


def des_cbc_encrypt(plaintext: bytes, key_bytes: bytes, iv: bytes | None = None) -> bytes:
    if iv is None:
        iv = secrets.token_bytes(8)
    elif len(iv) != 8:
        raise ValueError("Вектор ініціалізації (IV) має містити рівно 8 байтів.")

    round_keys = generate_round_keys(key_bytes)
    padded = pkcs7_pad(plaintext, 8)
    prev_cipher = iv
    ciphertext = bytearray()

    for i in range(0, len(padded), 8):
        block = padded[i:i + 8]
        xored = xor_bytes(block, prev_cipher)
        cipher_block = des_process_block(xored, round_keys, decrypt=False)
        ciphertext.extend(cipher_block)
        prev_cipher = cipher_block

    return iv + bytes(ciphertext)


def des_cbc_decrypt(iv_and_ciphertext: bytes, key_bytes: bytes) -> bytes:
    if len(iv_and_ciphertext) < 16 or (len(iv_and_ciphertext) - 8) % 8 != 0:
        raise ValueError("Некоректний розмір зашифрованого файлу (очікується 8 байтів IV + блоки по 8 байтів).")

    iv = iv_and_ciphertext[:8]
    ciphertext = iv_and_ciphertext[8:]
    round_keys = generate_round_keys(key_bytes)
    prev_cipher = iv
    padded_plain = bytearray()

    for i in range(0, len(ciphertext), 8):
        cipher_block = ciphertext[i:i + 8]
        decrypted_block = des_process_block(cipher_block, round_keys, decrypt=True)
        plain_block = xor_bytes(decrypted_block, prev_cipher)
        padded_plain.extend(plain_block)
        prev_cipher = cipher_block

    return pkcs7_unpad(bytes(padded_plain), 8)


def des_cbc_mac(data: bytes, key_bytes: bytes) -> bytes:
    round_keys = generate_round_keys(key_bytes)
    padded = pkcs7_pad(data, 8)
    prev_cipher = b"\x00" * 8

    for i in range(0, len(padded), 8):
        block = padded[i:i + 8]
        xored = xor_bytes(block, prev_cipher)
        prev_cipher = des_process_block(xored, round_keys, decrypt=False)

    return prev_cipher


def interactive_mode() -> int:
    print("=== ІНТЕРАКТИВНИЙ РЕЖИМ DES (CBC + CBC-MAC) ===")
    print("Оберіть дію:")
    print("  1 — Шифрування файлу (enc)")
    print("  2 — Розшифрування файлу (dec)")
    print("  3 — Обчислення CBC-MAC (mac)")
    print("  4 — Перевірка CBC-MAC (verify)")
    print("  5 — Сценарій Encrypt-then-MAC (два різні ключі)")
    choice = input("Ваш вибір (1-5): ").strip()

    try:
        if choice in {"1", "2", "3", "4"}:
            key_hex = getpass.getpass("Введіть ключ DES (16 hex-символів, введення приховано): ")
            key_bytes = validate_and_parse_key(key_hex)

        if choice == "1":
            in_path = input("Вхідний файл: ").strip()
            out_path = input("Вихідний зашифрований файл: ").strip()
            with open(in_path, "rb") as f:
                data = f.read()
            encrypted = des_cbc_encrypt(data, key_bytes)
            with open(out_path, "wb") as f:
                f.write(encrypted)
            print(f"[УСПІХ] Файл зашифровано у '{out_path}' (IV = {encrypted[:8].hex().upper()}).")
            return 0

        elif choice == "2":
            in_path = input("Зашифрований файл: ").strip()
            out_path = input("Вихідний розшифрований файл: ").strip()
            with open(in_path, "rb") as f:
                data = f.read()
            decrypted = des_cbc_decrypt(data, key_bytes)
            with open(out_path, "wb") as f:
                f.write(decrypted)
            print(f"[УСПІХ] Файл розшифровано у '{out_path}'.")
            return 0

        elif choice == "3":
            in_path = input("Вхідний файл: ").strip()
            with open(in_path, "rb") as f:
                data = f.read()
            tag = des_cbc_mac(data, key_bytes).hex().upper()
            print(f"MAC: {tag}")
            return 0

        elif choice == "4":
            in_path = input("Вхідний файл: ").strip()
            expected_tag = input("Очікуваний MAC (16 hex-символів): ").strip().upper()
            with open(in_path, "rb") as f:
                data = f.read()
            actual_tag = des_cbc_mac(data, key_bytes).hex().upper()
            if secrets.compare_digest(actual_tag, expected_tag):
                print("OK")
                return 0
            else:
                print("FAIL")
                return 1

        elif choice == "5":
            k_enc_hex = getpass.getpass("Введіть ключ шифрування K_enc (16 hex, приховано): ")
            k_mac_hex = getpass.getpass("Введіть ключ автентифікації K_mac (16 hex, приховано): ")
            k_enc = validate_and_parse_key(k_enc_hex)
            k_mac = validate_and_parse_key(k_mac_hex)
            if k_enc == k_mac:
                raise ValueError("Ключі для шифрування та MAC мають бути різними!")
            in_path = input("Вхідний файл: ").strip()
            out_path = input("Вихідний захищений файл: ").strip()
            with open(in_path, "rb") as f:
                data = f.read()
            enc_data = des_cbc_encrypt(data, k_enc)
            tag = des_cbc_mac(enc_data, k_mac).hex().upper()
            with open(out_path, "wb") as f:
                f.write(enc_data)
            print(f"[УСПІХ] Encrypt-then-MAC завершено. Файл: '{out_path}', MAC: {tag}")
            return 0

        else:
            print("Помилка: невідомий пункт меню.", file=sys.stderr)
            return 2

    except Exception as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 2


def print_usage() -> None:
    print("Використання:", file=sys.stderr)
    print("  sh run.sh enc    KEYHEX вхідний_файл вихідний_файл", file=sys.stderr)
    print("  sh run.sh dec    KEYHEX вхідний_файл вихідний_файл", file=sys.stderr)
    print("  sh run.sh mac    KEYHEX вхідний_файл", file=sys.stderr)
    print("  sh run.sh verify KEYHEX вхідний_файл TAGHEX", file=sys.stderr)
    print("  sh run.sh interactive", file=sys.stderr)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print_usage()
        return 2

    mode = argv[1].lower()

    if mode in {"interactive", "-i", "--interactive"}:
        return interactive_mode()

    if mode == "enc":
        if len(argv) != 5:
            print_usage()
            return 2
        key_hex, in_path, out_path = argv[2], argv[3], argv[4]
        try:
            key_bytes = validate_and_parse_key(key_hex)
            with open(in_path, "rb") as f:
                plaintext = f.read()
            encrypted = des_cbc_encrypt(plaintext, key_bytes)
            with open(out_path, "wb") as f:
                f.write(encrypted)
            return 0
        except Exception as exc:
            print(f"Помилка шифрування: {exc}", file=sys.stderr)
            return 2

    elif mode == "dec":
        if len(argv) != 5:
            print_usage()
            return 2
        key_hex, in_path, out_path = argv[2], argv[3], argv[4]
        try:
            key_bytes = validate_and_parse_key(key_hex)
            with open(in_path, "rb") as f:
                ciphertext = f.read()
            plaintext = des_cbc_decrypt(ciphertext, key_bytes)
            with open(out_path, "wb") as f:
                f.write(plaintext)
            return 0
        except Exception as exc:
            print(f"Помилка розшифрування: {exc}", file=sys.stderr)
            return 2

    elif mode == "mac":
        if len(argv) != 4:
            print_usage()
            return 2
        key_hex, in_path = argv[2], argv[3]
        try:
            key_bytes = validate_and_parse_key(key_hex)
            with open(in_path, "rb") as f:
                data = f.read()
            tag = des_cbc_mac(data, key_bytes).hex().upper()
            print(tag)
            return 0
        except Exception as exc:
            print(f"Помилка обчислення MAC: {exc}", file=sys.stderr)
            return 2

    elif mode == "verify":
        if len(argv) != 5:
            print_usage()
            return 2
        key_hex, in_path, tag_hex = argv[2], argv[3], argv[4].strip().upper()
        try:
            key_bytes = validate_and_parse_key(key_hex)
            if len(tag_hex) != 16:
                print("FAIL")
                return 1
            with open(in_path, "rb") as f:
                data = f.read()
            computed_tag = des_cbc_mac(data, key_bytes).hex().upper()
            if secrets.compare_digest(computed_tag, tag_hex):
                print("OK")
                return 0
            else:
                print("FAIL")
                return 1
        except Exception as exc:
            print(f"Помилка перевірки MAC: {exc}", file=sys.stderr)
            return 2

    else:
        print(f"Невідомий режим: {mode}", file=sys.stderr)
        print_usage()
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
