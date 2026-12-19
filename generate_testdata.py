#!/usr/bin/env python3
"""
generate_testdata.py
Генератор учебных ZIP-архивов, защищённых паролем по классическому
алгоритму PKZIP (ZipCrypto / "traditional PKWARE encryption").

ВНИМАНИЕ: скрипт работает только с файлами, которые он сам создаёт в
локальной тестовой папке. Не используйте его для атак на чужие архивы.

Что делает:
  1. Создаёт несколько коротких текстовых файлов-"секретов".
  2. Упаковывает их в ZIP-архивы, защищённые паролями из заранее
     заданного учебного набора (словаря).
  3. Сохраняет рядом:
       - список архивов и "правильных" паролей к ним (ground truth) —
         нужен только вам как автору работы, чтобы проверить программу;
       - учебный словарь (wordlist.txt) для подбора пароля, в который
         реальные пароли подмешаны вместе с "пустышками";
       - те же архивы в формате, пригодном для Hashcat (через John's
         zip2john, см. README.md).

Зависимости: только системная утилита `zip` (ZipCrypto, классический
"traditional" режим шифрования -e). Внешние пакеты не требуются.
"""

import os
import random
import secrets
import shutil
import subprocess
import sys

OUTPUT_DIR = "testdata"
N_ARCHIVES = 5

# Учебный набор "реальных" паролей —
REAL_PASSWORDS = ["qwerty123", "admin2024", "letmein", "P@ssw0rd", "zip_test1"]

# "Пустышки", которые увеличивают словарь и имитируют боевой wordlist.
DECOY_PASSWORDS = [
    "123456", "password", "iloveyou", "dragon", "monkey", "football",
    "123123", "abc123", "qazwsx", "trustno1", "hunter2", "sunshine",
    "princess", "welcome1", "login123", "master", "freedom", "whatever",
]


def check_zip_available():
    if shutil.which("zip") is None:
        sys.exit(
            "(например: sudo apt-get install zip) и повторите запуск."
        )


def make_secret_file(path: str, index: int) -> None:
    content = (
        f"Учебный секретный файл #{index}\n"
        f"Это тестовые данные для лабораторной работы по ZipCrypto.\n"
        f"Случайный маркер: {secrets.token_hex(8)}\n"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def build_encrypted_zip(zip_path: str, secret_path: str, password: str) -> None:
    if os.path.exists(zip_path):
        os.remove(zip_path)
    cmd = ["zip", "-e", "-P", password, "-j", zip_path, secret_path]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Ошибка создания {zip_path}: {result.stderr}")


def main():
    check_zip_available()
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    ground_truth = []
    for i, password in enumerate(REAL_PASSWORDS[:N_ARCHIVES], start=1):
        secret_path = os.path.join(OUTPUT_DIR, f"secret_{i}.txt")
        zip_path = os.path.join(OUTPUT_DIR, f"protected_{i}.zip")
        make_secret_file(secret_path, i)
        build_encrypted_zip(zip_path, secret_path, password)
        os.remove(secret_path)  # исходник не нужен, только зашифрованный архив
        ground_truth.append((os.path.basename(zip_path), password))
        print(f"[+] Создан {zip_path} (пароль скрыт в архиве)")

    with open(os.path.join(OUTPUT_DIR, "ground_truth.csv"), "w", encoding="utf-8") as f:
        f.write("archive,real_password\n")
        for name, pwd in ground_truth:
            f.write(f"{name},{pwd}\n")

    wordlist = list({*REAL_PASSWORDS[:N_ARCHIVES], *DECOY_PASSWORDS})
    random.shuffle(wordlist)
    with open(os.path.join(OUTPUT_DIR, "wordlist.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(wordlist) + "\n")

    print("\nГотово.")
    print(f"Архивы и словарь находятся в папке: {OUTPUT_DIR}/")
    print("ground_truth.csv — для самопроверки (не используйте его как 'решение' при демонстрации подбора).")


if __name__ == "__main__":
    main()
