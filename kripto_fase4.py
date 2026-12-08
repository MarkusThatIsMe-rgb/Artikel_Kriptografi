
import os
import hashlib
import hmac

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


# Membuat dua kunci terpisah:
# 32 byte untuk AES-256 dan 32 byte untuk HMAC-SHA256
encryption_key = os.urandom(32)
authentication_key = os.urandom(32)


def encrypt_message(message):
    # Membuat IV acak untuk AES-CBC
    iv = os.urandom(16)

    # Mengubah pesan menjadi bytes
    plaintext = message.encode("utf-8")

    # Enkripsi menggunakan AES-256-CBC
    cipher = AES.new(encryption_key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    # Membuat HMAC dari IV dan ciphertext
    data = iv + ciphertext
    tag = hmac.new(
        authentication_key, data, hashlib.sha256
    ).digest()

    return iv, ciphertext, tag


def decrypt_message(iv, ciphertext, tag):
    # Memeriksa integritas sebelum dekripsi
    data = iv + ciphertext
    expected_tag = hmac.new(
        authentication_key, data, hashlib.sha256
    ).digest()

    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Pesan ditolak: autentikasi gagal!")

    # Dekripsi jika autentikasi berhasil
    cipher = AES.new(encryption_key, AES.MODE_CBC, iv)
    plaintext = unpad(
        cipher.decrypt(ciphertext), AES.block_size
    )

    return plaintext.decode("utf-8")


# Pesan asli
message = "Halo, ini pesan rahasia!"

print("=== PENGUJIAN AES-256 DAN HMAC-SHA256 ===")
print("Pesan asli :", message)

# Pengujian 1: Enkripsi
iv, ciphertext, tag = encrypt_message(message)
print("\n[1] ENKRIPSI")
print("Ciphertext :", ciphertext.hex())

# Pengujian 2: Dekripsi normal
print("\n[2] DEKRIPSI NORMAL")
try:
    result = decrypt_message(iv, ciphertext, tag)
    print("Hasil      :", result)
    print("Status     : BERHASIL")
except ValueError as error:
    print("Status     :", error)

# Pengujian 3: Manipulasi ciphertext
print("\n[3] PENGUJIAN MANIPULASI PESAN")
modified = bytearray(ciphertext)
modified[0] ^= 1

try:
    result = decrypt_message(iv, bytes(modified), tag)
    print("Hasil      :", result)
except ValueError as error:
    print("Status     :", error)
