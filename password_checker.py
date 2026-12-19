#!/usr/bin/env python3
"""
password_checker.py
Офлайн-проверка словаря паролей против ZIP-архивов, защищённых
классическим алгоритмом ZipCrypto (PKZIP "traditional encryption").

Как это работает (коротко):
  Для ZipCrypto пароль превращается в три 32-битных ключа (key0, key1,
  key2) через обычный CRC32-замес каждого байта пароля. Эти ключи
  генерируют байтовый поток (keystream), которым XOR'ится 12-байтовый
  "заголовок проверки" перед каждым зашифрованным файлом в архиве.
  Последний байт расшифрованного заголовка должен совпасть со старшим
  байтом CRC32 исходного файла (он хранится в архиве открытым текстом).
  Это позволяет проверить пароль-кандидат, расшифровав всего 12 байт —
  без распаковки всего содержимого. Именно так работают быстрые
  программы подбора (fcrackzip, pkcrack, Hashcat -m 17200 и т.д.).

Два режима проверки в этом модуле:
  1. fast_check()  — ручная реализация алгоритма выше (быстрая, как у
                      Hashcat: проверяется только check-byte).
  2. verify_check() — "честная" проверка через стандартный модуль
                      zipfile (распаковывает содержимое), используется
                      только для финального подтверждения найденного
                      пароля, чтобы исключить редкие ложные срабатывания
                      fast_check (вероятность ~1/256 на файл).

Зависимости: только стандартная библиотека Python (zlib, zipfile).
"""

import time
import zipfile
import zlib
from dataclasses import dataclass


def _build_crc_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        table.append(c)
    return table


_CRC_TABLE = _build_crc_table()


def _crc32_step(crc: int, byte: int) -> int:
    return (crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]


def _update_keys(keys, byte):
    k0, k1, k2 = keys
    k0 = _crc32_step(k0, byte) & 0xFFFFFFFF
    k1 = (k1 + (k0 & 0xFF)) & 0xFFFFFFFF
    k1 = (k1 * 134775813 + 1) & 0xFFFFFFFF
    k2 = _crc32_step(k2, (k1 >> 24) & 0xFF) & 0xFFFFFFFF
    return k0, k1, k2


def _init_keys(password: bytes):
    keys = (0x12345678, 0x23456789, 0x34567890)
    for b in password:
        keys = _update_keys(keys, b)
    return keys


def _decrypt_byte(keys):
    k2 = keys[2]
    temp = (k2 | 2) & 0xFFFF
    return ((temp * (temp ^ 1)) >> 8) & 0xFF


def fast_check(encrypted_header: bytes, expected_check_byte: int, password: bytes) -> bool:

    keys = _init_keys(password)
    last_plain = 0
    for c in encrypted_header:
        p = c ^ _decrypt_byte(keys)
        keys = _update_keys(keys, p)
        last_plain = p
    return last_plain == expected_check_byte


@dataclass
class ZipTarget:
    path: str
    name_in_zip: str
    encrypted_header: bytes
    expected_check_byte: int


def load_target(zip_path: str) -> ZipTarget:
    with zipfile.ZipFile(zip_path) as zf:
        info = zf.infolist()[0]
        if not (info.flag_bits & 0x1):
            raise ValueError(f"{zip_path}: первый файл не зашифрован")
        with open(zip_path, "rb") as fh:
            fh.seek(info.header_offset)

            local_header = fh.read(30)
            name_len = int.from_bytes(local_header[26:28], "little")
            extra_len = int.from_bytes(local_header[28:30], "little")
            fh.seek(name_len + extra_len, 1)
            enc_header = fh.read(12)
        if info.flag_bits & 0x8:

            _, _, _, hour, minute, second = info.date_time
            dos_time = (hour << 11) | (minute << 5) | (second // 2)
            expected = (dos_time >> 8) & 0xFF
        else:
            expected = (info.CRC >> 24) & 0xFF
        return ZipTarget(zip_path, info.filename, enc_header, expected)


def verify_check(zip_path: str, password: str) -> bool:

    try:
        with zipfile.ZipFile(zip_path) as zf:
            zf.setpassword(password.encode())
            name = zf.infolist()[0].filename
            zf.read(name)
        return True
    except (RuntimeError, zlib.error, zipfile.BadZipFile):
        return False


def crack_zip(zip_path: str, wordlist_path: str):
    """
    Перебирает пароли из словаря против одного архива.
    Возвращает (найденный_пароль_или_None, число_проверенных, время_сек).
    """
    target = load_target(zip_path)
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        candidates = [line.rstrip("\n") for line in f if line.strip()]

    start = time.perf_counter()
    tried = 0
    found = None
    for candidate in candidates:
        tried += 1
        if fast_check(target.encrypted_header, target.expected_check_byte, candidate.encode()):
            if verify_check(zip_path, candidate):
                found = candidate
                break
    elapsed = time.perf_counter() - start
    return found, tried, elapsed


def main():
    import argparse
    import glob
    import os

    parser = argparse.ArgumentParser(description="Офлайн-подбор паролей к ZIP (ZipCrypto)")
    parser.add_argument("--dir", default="testdata", help="папка с архивами protected_*.zip")
    parser.add_argument("--wordlist", default=None, help="путь к словарю (по умолчанию <dir>/wordlist.txt)")
    args = parser.parse_args()

    wordlist = args.wordlist or os.path.join(args.dir, "wordlist.txt")
    archives = sorted(glob.glob(os.path.join(args.dir, "protected_*.zip")))
    if not archives:
        print(f"Архивы не найдены в {args.dir}/. Сначала запустите generate_testdata.py")
        return

    print(f"{'Архив':<28}{'Пароль':<16}{'Попыток':<10}{'Время, с':<10}")
    total_time = 0.0
    for zip_path in archives:
        found, tried, elapsed = crack_zip(zip_path, wordlist)
        total_time += elapsed
        print(f"{os.path.basename(zip_path):<28}{(found or '-'):<16}{tried:<10}{elapsed:<10.4f}")
    print(f"\nСуммарное время перебора: {total_time:.4f} с")


if __name__ == "__main__":
    main()
