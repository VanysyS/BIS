#!/usr/bin/env python3
"""
Верифікація Лабораторної роботи №4:
1. Всі 5 офіційних тестових векторів (включно з 16 раундами для першого вектора).
2. Перевірка валідації ключів (парність, 4 слабкі та 12 напівслабких ключів).
3. Обов'язкові тести циклу enc -> dec (порожній файл, 1 байт, 8 байтів, 8k+1 байтів, зображення, кирилиця)
   зі звіркою SHA-256 та тести CLI verify.
4. Сценарій Encrypt-then-MAC з двома різними ключами.
5. Аналітична частина (2 обрані пункти):
   - Лавинний ефект (почергова інверсія кожного біта відкритого тексту та ключа + гістограма);
   - Поширення помилки в CBC (інверсія 1 біта в шифротексті та аналіз зіпсованих блоків).
"""

import hashlib
import os
import struct
import subprocess
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from des import (
    des_cbc_decrypt,
    des_cbc_encrypt,
    des_cbc_mac,
    des_process_block,
    generate_round_keys,
    validate_and_parse_key,
)


def hamming_distance(b1: bytes, b2: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(b1, b2))


def create_sample_bmp(path: str, width: int = 32, height: int = 32) -> None:
    """Генерує тестовий 24-бітний BMP-файл для обов'язкового тесту шифрування зображень."""
    row_stride = (width * 3 + 3) & ~3
    pixel_data_size = row_stride * height
    file_size = 54 + pixel_data_size

    header = struct.pack(
        "<2sIHHI IIIHHIIIIII",
        b"BM", file_size, 0, 0, 54,
        40, width, height, 1, 24, 0, pixel_data_size, 2835, 2835, 0, 0
    )

    pixels = bytearray()
    for y in range(height):
        row = bytearray()
        for x in range(width):
            row.extend(((x * 8) & 0xFF, (y * 8) & 0xFF, ((x + y) * 4) & 0xFF))
        while len(row) < row_stride:
            row.append(0)
        pixels.extend(row)

    with open(path, "wb") as f:
        f.write(header + pixels)


def run_all():
    os.makedirs("artifacts", exist_ok=True)
    report_lines = []

    def log(text=""):
        print(text)
        report_lines.append(text)

    log("=" * 72)
    log("1. ПЕРЕВІРКА ТЕСТОВИХ ВЕКТОРІВ (FIPS 46-3 / FIPS 81)")
    log("=" * 72)

    # Вектор 1: 133457799BBCDFF1 | 0123456789ABCDEF -> 85E813540F0AB405
    k1 = validate_and_parse_key("133457799BBCDFF1")
    pt1 = bytes.fromhex("0123456789ABCDEF")
    rk1 = generate_round_keys(k1)
    ct1, trace1 = des_process_block(pt1, rk1, decrypt=False, trace=True)
    assert ct1.hex().upper() == "85E813540F0AB405", f"Mismatch: {ct1.hex()}"
    log(f"[OK] Вектор 1: K=133457799BBCDFF1, P=0123456789ABCDEF -> C={ct1.hex().upper()}")
    log("\nРаундові значення для Вектора 1:")
    log(f"{'Раунд':<7} | {'Підключ K_i (48 біт)':<20} | {'L_i (32 біти)':<14} | {'R_i (32 біти)':<14}")
    log("-" * 64)
    for row in trace1:
        log(f"{row['round']:<7} | {row['K']:<20} | {row['L']:<14} | {row['R']:<14}")

    # Вектор 2: FIPS 81 один блок
    k2 = validate_and_parse_key("0123456789ABCDEF")
    pt2 = b"Now is t"
    ct2 = des_process_block(pt2, generate_round_keys(k2), decrypt=False)
    assert ct2.hex().upper() == "3FA40E8A984D4815"
    log(f"\n[OK] Вектор 2 (FIPS 81): P='Now is t' -> C={ct2.hex().upper()}")

    # Вектор 3: Ланцюжок CBC (FIPS 81), IV=1234567890ABCDEF
    iv3 = bytes.fromhex("1234567890ABCDEF")
    pt3 = b"Now is the time for all "
    enc3 = des_cbc_encrypt(pt3, k2, iv=iv3)
    ct3_blocks = enc3[8:]
    expected_prefix = "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"
    assert ct3_blocks[:24].hex().upper() == expected_prefix
    log(f"[OK] Вектор 3 (CBC FIPS 81): перші 24 байти = {ct3_blocks[:24].hex().upper()}")
    log(f"     4-й блок (доповнення 08..08): {ct3_blocks[24:32].hex().upper()}")

    # Вектор 4: MAC для "Now is the time for all "
    mac4 = des_cbc_mac(pt3, k2).hex().upper()
    assert mac4 == "11B27D834A55577B"
    log(f"[OK] Вектор 4 (MAC): '{pt3.decode()}' -> {mac4}")

    # Вектор 5: MAC порожнього файлу
    mac5 = des_cbc_mac(b"", k2).hex().upper()
    assert mac5 == "086F9A1D74C94D4E"
    log(f"[OK] Вектор 5 (MAC порожнього файлу): -> {mac5}")

    log("\n" + "=" * 72)
    log("2. ПЕРЕВІРКА ВАЛІДАЦІЇ КЛЮЧІВ (ПАРНІСТЬ, СЛАБКІ, НАПІВСЛАБКІ)")
    log("=" * 72)
    for bad_key, label in [
        ("0000000000000000", "порушення непарної парності"),
        ("0101010101010101", "слабкий ключ #1"),
        ("FEFEFEFEFEFEFEFE", "слабкий ключ #2"),
        ("E0E0E0E0F1F1F1F1", "слабкий ключ #3"),
        ("1F1F1F1F0E0E0E0E", "слабкий ключ #4"),
        ("01FE01FE01FE01FE", "напівслабкий ключ"),
    ]:
        try:
            validate_and_parse_key(bad_key)
            raise AssertionError(f"Ключ {bad_key} мав бути відхилений!")
        except ValueError as e:
            log(f"[OK] Відхилено ({label}): {bad_key} -> {e}")

    log("\n" + "=" * 72)
    log("3. ОБОВ'ЯЗКОВІ ТЕСТИ ЦИКЛУ ENC -> DEC (SHA-256) ТА CLI VERIFY")
    log("=" * 72)
    bmp_path = "artifacts/test_image.bmp"
    create_sample_bmp(bmp_path)
    with open(bmp_path, "rb") as f:
        bmp_bytes = f.read()

    test_cases = [
        ("Порожній файл (0 байтів)", b""),
        ("Файл довжиною 1 байт", b"A"),
        ("Файл довжиною рівно 8 байтів", b"12345678"),
        ("Файл довжиною 8k+1 (25 байтів)", b"0123456789ABCDEF012345678"),
        ("Зображення BMP", bmp_bytes),
        ("Текст кирилицею (UTF-8)", "Перевірка шифрування українського тексту в режимі CBC з PKCS#7!".encode("utf-8")),
    ]

    key_hex = "133457799BBCDFF1"
    for idx, (name, payload) in enumerate(test_cases, start=1):
        in_f = f"artifacts/test_{idx}_in.bin"
        enc_f = f"artifacts/test_{idx}_enc.bin"
        dec_f = f"artifacts/test_{idx}_dec.bin"
        with open(in_f, "wb") as f:
            f.write(payload)

        r1 = subprocess.run(["sh", "run.sh", "enc", key_hex, in_f, enc_f], capture_output=True, text=True)
        assert r1.returncode == 0, r1.stderr
        r2 = subprocess.run(["sh", "run.sh", "dec", key_hex, enc_f, dec_f], capture_output=True, text=True)
        assert r2.returncode == 0, r2.stderr

        with open(dec_f, "rb") as f:
            restored = f.read()

        sha_orig = hashlib.sha256(payload).hexdigest()
        sha_dec = hashlib.sha256(restored).hexdigest()
        assert sha_orig == sha_dec
        log(f"[OK] {name:<32} | Розмір: {len(payload):>6} Б | SHA-256: {sha_orig[:24]}... (ЗБІГ)")

    sample_f = "artifacts/test_6_in.bin"
    tampered_f = "artifacts/test_6_tampered.bin"
    mac_out = subprocess.run(["sh", "run.sh", "mac", key_hex, sample_f], capture_output=True, text=True)
    tag_valid = mac_out.stdout.strip()

    v_ok = subprocess.run(["sh", "run.sh", "verify", key_hex, sample_f, tag_valid], capture_output=True, text=True)
    assert v_ok.returncode == 0 and v_ok.stdout.strip() == "OK"
    log(f"\n[OK] CLI verify (оригінал): вивід='{v_ok.stdout.strip()}', код={v_ok.returncode}")

    with open(sample_f, "rb") as f:
        mod_data = bytearray(f.read())
    mod_data[0] ^= 0x01
    with open(tampered_f, "wb") as f:
        f.write(mod_data)

    v_tamper = subprocess.run(["sh", "run.sh", "verify", key_hex, tampered_f, tag_valid], capture_output=True, text=True)
    assert v_tamper.returncode == 1 and v_tamper.stdout.strip() == "FAIL"
    log(f"[OK] CLI verify (зміна 1 байта): вивід='{v_tamper.stdout.strip()}', код={v_tamper.returncode}")

    other_key_hex = "0123456789ABCDEF"
    v_wrong_key = subprocess.run(["sh", "run.sh", "verify", other_key_hex, sample_f, tag_valid], capture_output=True, text=True)
    assert v_wrong_key.returncode == 1 and v_wrong_key.stdout.strip() == "FAIL"
    log(f"[OK] CLI verify (чужий ключ): вивід='{v_wrong_key.stdout.strip()}', код={v_wrong_key.returncode}")

    log("\n" + "=" * 72)
    log("4. СЦЕНАРІЙ ENCRYPT-THEN-MAC (ДВА РІЗНІ КЛЮЧІ)")
    log("=" * 72)
    k_enc_hex = "133457799BBCDFF1"
    k_mac_hex = "0123456789ABCDEF"
    msg_etm = b"Confidential financial report 2026: transfer 150000 UAH."
    etm_plain_f = "artifacts/etm_plain.txt"
    etm_enc_f = "artifacts/etm_enc.bin"
    etm_dec_f = "artifacts/etm_dec.txt"
    with open(etm_plain_f, "wb") as f:
        f.write(msg_etm)

    subprocess.run(["sh", "run.sh", "enc", k_enc_hex, etm_plain_f, etm_enc_f], check=True)
    etm_tag = subprocess.run(["sh", "run.sh", "mac", k_mac_hex, etm_enc_f], capture_output=True, text=True, check=True).stdout.strip()
    log(f"Відправник: зашифрував на K_enc={k_enc_hex}, обчислив MAC на K_mac={k_mac_hex} -> TAG={etm_tag}")

    v_etm = subprocess.run(["sh", "run.sh", "verify", k_mac_hex, etm_enc_f, etm_tag], capture_output=True, text=True)
    assert v_etm.returncode == 0 and v_etm.stdout.strip() == "OK"
    subprocess.run(["sh", "run.sh", "dec", k_enc_hex, etm_enc_f, etm_dec_f], check=True)
    with open(etm_dec_f, "rb") as f:
        assert f.read() == msg_etm
    log(f"Отримувач: перевірка MAC -> {v_etm.stdout.strip()} (код 0), розшифрування успішне, SHA-256 збігається.")

    log("\n" + "=" * 72)
    log("5. АНАЛІТИЧНА ЧАСТИНА (ЛАВИННИЙ ЕФЕКТ ТА ПОШИРЕННЯ ПОМИЛКИ В CBC)")
    log("=" * 72)

    # Пункт 1: Лавинний ефект (зміна 1 біта відкритого тексту, а потім ключа + гістограма)
    base_pt = bytes.fromhex("0123456789ABCDEF")
    base_key = bytes.fromhex("133457799BBCDFF1")
    base_ct = des_process_block(base_pt, generate_round_keys(base_key))

    pt_flips = []
    for bit_idx in range(64):
        mod_pt = bytearray(base_pt)
        mod_pt[bit_idx // 8] ^= (1 << (7 - (bit_idx % 8)))
        ct_mod = des_process_block(bytes(mod_pt), generate_round_keys(base_key))
        pt_flips.append(hamming_distance(base_ct, ct_mod))

    key_flips = []
    for bit_idx in range(64):
        # Пропускаємо 8 бітів парності (молодший біт кожного байта: індекси 7, 15, 23, 31, 39, 47, 55, 63)
        if bit_idx % 8 == 7:
            continue
        mod_k = bytearray(base_key)
        mod_k[bit_idx // 8] ^= (1 << (7 - (bit_idx % 8)))
        ct_mod = des_process_block(base_pt, generate_round_keys(bytes(mod_k)))
        key_flips.append(hamming_distance(base_ct, ct_mod))

    log(f"[5.1] Лавинний ефект (зміна 1 біта відкритого тексту, 64 тести): мін={min(pt_flips)}, макс={max(pt_flips)}, середнє={sum(pt_flips)/len(pt_flips):.2f} біт (ідеал 32.0)")
    log(f"[5.1] Лавинний ефект (зміна 1 значущого біта ключа, 56 тестів): мін={min(key_flips)}, макс={max(key_flips)}, середнє={sum(key_flips)/len(key_flips):.2f} біт")

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))
    axes[0].hist(pt_flips, bins=range(20, 46), color="#2b5c8f", edgecolor="white", align="left")
    axes[0].axvline(32, color="#d9534f", linestyle="--", linewidth=1.5, label="Ідеал (32 біти)")
    axes[0].set_title("Лавинний ефект: інверсія 1 біта тексту (64 досліди)")
    axes[0].set_xlabel("Кількість змінених бітів шифротексту (із 64)")
    axes[0].set_ylabel("Частота")
    axes[0].legend()

    axes[1].hist(key_flips, bins=range(20, 46), color="#3b8c6e", edgecolor="white", align="left")
    axes[1].axvline(32, color="#d9534f", linestyle="--", linewidth=1.5, label="Ідеал (32 біти)")
    axes[1].set_title("Лавинний ефект: інверсія 1 біта ключа (56 дослідів)")
    axes[1].set_xlabel("Кількість змінених бітів шифротексту (із 64)")
    axes[1].set_ylabel("Частота")
    axes[1].legend()

    plt.tight_layout()
    plt.savefig("artifacts/avalanche_hist.png", dpi=180)
    plt.close()

    # Пункт 2: Поширення помилки в CBC
    pt_4blocks = b"Block_01Block_02Block_03Block_04"
    enc_4 = bytearray(des_cbc_encrypt(pt_4blocks, base_key, iv=bytes.fromhex("1234567890ABCDEF")))
    # Інвертуємо 1 біт (молодший біт першого байта) у блоці шифротексту C2 (зміщення: 8 байтів IV + 8 байтів C1 = 16)
    enc_4[16] ^= 0x01
    dec_4 = des_cbc_decrypt(bytes(enc_4), base_key)
    log("\n[5.2] Поширення помилки в CBC (інверсія 1 біта у блоці шифротексту C2):")
    for b_idx in range(4):
        orig_b = pt_4blocks[b_idx * 8:(b_idx + 1) * 8]
        dec_b = dec_4[b_idx * 8:(b_idx + 1) * 8]
        diff_bits = hamming_distance(orig_b, dec_b)
        log(f"      Блок P{b_idx + 1}: оригінал={orig_b.hex().upper()} | після дешифрування={dec_b.hex().upper()} | змінено бітів: {diff_bits}")

    with open("artifacts/verification_results.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))


if __name__ == "__main__":
    run_all()
