"""
Checkpoint 1 - Vigenere Breaker
Fase 1: Break It

Alur:
1. Kita buat plaintext sendiri
2. Enkripsi dengan Vigenere + kunci rahasia
3. Lupakan kunci, pecahkan dengan Kasiski + IC + frekuensi
4. Bandingkan hasil dengan kunci asli
"""

from collections import Counter
import re

# =========================================================
# UTILITAS
# =========================================================

def bersihkan(teks: str) -> str:
    return re.sub(r'[^A-Z]', '', teks.upper())

def h2a(c: str) -> int:
    return ord(c) - ord('A')

def a2h(n: int) -> str:
    return chr((n % 26) + ord('A'))

# =========================================================
# ENKRIPSI VIGENERE (untuk membuat ciphertext)
# =========================================================

def vigenere_encrypt(plaintext: str, kunci: str) -> str:
    plaintext = bersihkan(plaintext)
    kunci = bersihkan(kunci)
    hasil = []
    for i, c in enumerate(plaintext):
        p = h2a(c)
        k = h2a(kunci[i % len(kunci)])
        hasil.append(a2h((p + k) % 26))
    return ''.join(hasil)

def vigenere_decrypt(ciphertext: str, kunci: str) -> str:
    ciphertext = bersihkan(ciphertext)
    kunci = bersihkan(kunci)
    hasil = []
    for i, c in enumerate(ciphertext):
        c_val = h2a(c)
        k = h2a(kunci[i % len(kunci)])
        hasil.append(a2h((c_val - k) % 26))
    return ''.join(hasil)

# =========================================================
# 1. KASISKI
# =========================================================

def cari_repetisi(teks, panjang_pola=3):
    pola = {}
    for i in range(len(teks) - panjang_pola + 1):
        sub = teks[i:i+panjang_pola]
        pola.setdefault(sub, []).append(i)
    return {k: v for k, v in pola.items() if len(v) > 1}

def hitung_jarak(posisi):
    return [posisi[i+1] - posisi[i] for i in range(len(posisi)-1)]

def faktor_dari(n):
    return [f for f in range(2, n+1) if n % f == 0]

def tebak_panjang_kunci_kasiski(teks, panjang_pola=3, maks_kunci=20):
    print("=" * 60)
    print("LANGKAH 1: KASISKI EXAMINATION")
    print("=" * 60)
    repetisi = cari_repetisi(teks, panjang_pola)
    if not repetisi:
        print("[!] Tidak ada repetisi.")
        return []
    semua_jarak = []
    for sub, posisi in repetisi.items():
        jarak = hitung_jarak(posisi)
        semua_jarak.extend(jarak)
        print(f"  Pola '{sub}' di posisi {posisi} -> jarak {jarak}")
    print(f"\n  Semua jarak: {semua_jarak}")
    frek_faktor = Counter()
    for j in semua_jarak:
        for f in faktor_dari(j):
            if f <= maks_kunci:
                frek_faktor[f] += 1
    print("\n  Frekuensi faktor pembagi:")
    for f, c in frek_faktor.most_common(5):
        print(f"    Panjang {f:2d} -> muncul {c}x")
    return [f for f, _ in frek_faktor.most_common(5)]

# =========================================================
# 2. INDEX OF COINCIDENCE
# =========================================================

def hitung_ic(teks):
    N = len(teks)
    if N <= 1:
        return 0.0
    frek = Counter(teks)
    return sum(f*(f-1) for f in frek.values()) / (N*(N-1))

def ic_rata_per_kolom(teks, panjang_kunci):
    kolom = [teks[i::panjang_kunci] for i in range(panjang_kunci)]
    ic_list = [hitung_ic(k) for k in kolom if len(k) > 1]
    return sum(ic_list)/len(ic_list) if ic_list else 0.0

def validasi_panjang_kunci(teks, kandidat):
    print("\n" + "=" * 60)
    print("LANGKAH 2: VALIDASI PANJANG KUNCI DENGAN IC")
    print("=" * 60)
    print(f"  IC ciphertext keseluruhan: {hitung_ic(teks):.4f}")
    print(f"  Referensi: mono ~0.068 | poli ~0.038\n")
    hasil = []
    for k in kandidat:
        ic = ic_rata_per_kolom(teks, k)
        hasil.append((k, ic))
        print(f"  Panjang kunci {k:2d} -> IC rata-rata = {ic:.4f}")
    terbaik = max(hasil, key=lambda x: x[1])
    print(f"\n  [Kesimpulan] Panjang kunci terbaik: {terbaik[0]} (IC = {terbaik[1]:.4f})")
    return terbaik[0]

# =========================================================
# 3. FREKUENSI PER KOLOM
# =========================================================

FREK_INDONESIA = {
    'A': 0.19, 'N': 0.12, 'E': 0.10, 'I': 0.09, 'T': 0.08,
    'R': 0.07, 'U': 0.06, 'S': 0.05, 'D': 0.04, 'K': 0.04,
    'M': 0.03, 'G': 0.03, 'L': 0.03, 'B': 0.02, 'P': 0.02,
}

def skor_kandidat(teks, referensi):
    frek = Counter(teks)
    total = sum(frek.values())
    return sum((frek.get(h,0)/total)*p for h,p in referensi.items()) if total else 0

def tebak_shift_kolom(kolom, referensi):
    terbaik = (0, -1, '')
    for shift in range(26):
        dekripsi = ''.join(a2h(h2a(c) - shift) for c in kolom)
        skor = skor_kandidat(dekripsi, referensi)
        if skor > terbaik[1]:
            huruf_sering = Counter(kolom).most_common(1)[0][0]
            terbaik = (shift, skor, huruf_sering)
    return terbaik

def analisis_per_kolom(teks, panjang_kunci, referensi):
    print("\n" + "=" * 60)
    print("LANGKAH 3: ANALISIS FREKUENSI PER KOLOM")
    print("=" * 60)
    kolom_kolom = [teks[i::panjang_kunci] for i in range(panjang_kunci)]
    kunci = []
    for i, kolom in enumerate(kolom_kolom):
        shift, skor, huruf_sering = tebak_shift_kolom(kolom, referensi)
        kunci.append(a2h(shift))
        print(f"  Kolom {i+1}: huruf terbanyak '{huruf_sering}' -> shift {shift:2d} ('{a2h(shift)}') | skor {skor:.4f}")
    kunci_str = ''.join(kunci)
    print(f"\n  [Kesimpulan] Kunci tebakan: {kunci_str}")
    return kunci_str

# =========================================================
# MAIN
# =========================================================

def pecahkan_vigenere(ciphertext, bahasa="indonesia"):
    print("\n" + "#" * 60)
    print("# VIGENERE BREAKER")
    print("#" * 60)
    print(f"\nCiphertext: {ciphertext}\n")
    referensi = FREK_INDONESIA
    teks = bersihkan(ciphertext)
    print(f"Panjang ciphertext: {len(teks)} karakter\n")
    kandidat = tebak_panjang_kunci_kasiski(teks)
    if not kandidat:
        return
    panjang_kunci = validasi_panjang_kunci(teks, kandidat)
    kunci = analisis_per_kolom(teks, panjang_kunci, referensi)
    plaintext = vigenere_decrypt(teks, kunci)
    print("\n" + "=" * 60)
    print("LANGKAH 4: DEKRIPSI")
    print("=" * 60)
    print(f"  Panjang kunci : {panjang_kunci}")
    print(f"  Kunci tebakan : {kunci}")
    print(f"  Plaintext     : {plaintext}")
    return {"panjang_kunci": panjang_kunci, "kunci": kunci, "plaintext": plaintext}

if __name__ == "__main__":
    # ============================================
    # TAHAP 1: Kita buat ciphertext sendiri
    # ============================================
    plaintext_asli = """
    KRIPTOGRAFI BUKAN SEKADAR ALGORITMA TETAPI SOAL MEMENUHI
    PROPERTI KEAMANAN YANG SPESIFIK CONFIDENTIALITY INTEGRITY
    AUTHENTICATION DAN NON REPUDIATION SISTEM YANG AMAN ADALAH
    SISTEM YANG AMAN TERHADAP PENYERANG TERTENTU DALAM ASUMSI
    TERTENTU
    """
    kunci_asli = "KRIPTO"

    ciphertext = vigenere_encrypt(plaintext_asli, kunci_asli)

    print("=" * 60)
    print("TAHAP 1: ENKRIPSI (SIMULASI)")
    print("=" * 60)
    print(f"Plaintext asli : {bersihkan(plaintext_asli)}")
    print(f"Kunci asli     : {kunci_asli}")
    print(f"Ciphertext     : {ciphertext}")
    print()

    # ============================================
    # TAHAP 2: Lupakan kunci, pecahkan!
    # ============================================
    print("=" * 60)
    print("TAHAP 2: PEMECAHAN (KITA PURA-PURA TIDAK TAHU KUNCI)")
    print("=" * 60)

    hasil = pecahkan_vigenere(ciphertext, bahasa="indonesia")

    # ============================================
    # TAHAP 3: Verifikasi
    # ============================================
    print("\n" + "=" * 60)
    print("TAHAP 3: VERIFIKASI")
    print("=" * 60)
    print(f"  Kunci asli    : {kunci_asli}")
    print(f"  Kunci tebakan : {hasil['kunci']}")
    print(f"  Cocok?        : {kunci_asli == hasil['kunci']}")
    print(f"\n  Plaintext asli    : {bersihkan(plaintext_asli)}")
    print(f"  Plaintext tebakan : {hasil['plaintext']}")
