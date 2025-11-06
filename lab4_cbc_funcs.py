#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Funciones por algoritmo (CBC) + demo mínima.
Requisitos: PyCryptodome (Crypto.*)
Tamaños: DES k/iv=8, AES-256 k=32 iv=16, 3DES k=24 iv=8.
"""
from Crypto.Cipher import DES, AES, DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# Ajustes mínimos (mismos que en el script principal)
def fit_key(k, n, algo=None):
    if len(k) < n:
        k += get_random_bytes(n - len(k))
    if len(k) > n:
        k = k[:n]
    if (algo or '').lower() in ('3des', 'des3', 'tdes'):
        k = DES3.adjust_key_parity(k)
        try:
            DES3.new(k, DES3.MODE_CBC, iv=b'\0'*8)
        except ValueError:
            while True:
                t = DES3.adjust_key_parity(get_random_bytes(n))
                try:
                    DES3.new(t, DES3.MODE_CBC, iv=b'\0'*8); k = t; break
                except ValueError:
                    pass
    return k

def fit_iv(iv, n):
    if len(iv) == 0:
        return get_random_bytes(n)
    if len(iv) < n:
        return iv + get_random_bytes(n - len(iv))
    return iv[:n] if len(iv) > n else iv

# DES (CBC)
def des_cbc_encrypt(plaintext, key, iv):
    k = fit_key(key, 8, 'des'); v = fit_iv(iv, 8)
    ct = DES.new(k, DES.MODE_CBC, iv=v).encrypt(pad(plaintext, 8))
    return ct, k, v

def des_cbc_decrypt(ciphertext, key, iv):
    return unpad(DES.new(key, DES.MODE_CBC, iv=iv).decrypt(ciphertext), 8)

# AES-256 (CBC)
def aes256_cbc_encrypt(plaintext, key, iv):
    k = fit_key(key, 32, 'aes'); v = fit_iv(iv, 16)
    ct = AES.new(k, AES.MODE_CBC, iv=v).encrypt(pad(plaintext, 16))
    return ct, k, v

def aes256_cbc_decrypt(ciphertext, key, iv):
    return unpad(AES.new(key, AES.MODE_CBC, iv=iv).decrypt(ciphertext), 16)

# 3DES (CBC)
def tdes_cbc_encrypt(plaintext, key, iv):
    k = fit_key(key, 24, '3des'); v = fit_iv(iv, 8)
    ct = DES3.new(k, DES3.MODE_CBC, iv=v).encrypt(pad(plaintext, 8))
    return ct, k, v

def tdes_cbc_decrypt(ciphertext, key, iv):
    return unpad(DES3.new(key, DES3.MODE_CBC, iv=iv).decrypt(ciphertext), 8)

# Demo mínima interactiva
if __name__ == '__main__':
    print('DES k=8 IV=8 | AES-256 k=32 IV=16 | 3DES k=24 IV=8 (CBC)')
    pt = input('Texto a cifrar: ').encode()

    print('\nDES')
    dk = input('Key DES (8B): ').encode(); dv = input('IV DES (8B): ').encode()
    ct, fk, fv = des_cbc_encrypt(pt, dk, dv)
    print('Clave DES (hex):', fk.hex(), '\nIV DES (hex):', fv.hex(), '\nCifrado DES (hex):', ct.hex(),
          '\nDescifrado DES:', des_cbc_decrypt(ct, fk, fv).decode())

    print('\nAES-256')
    ak = input('Key AES-256 (32B): ').encode(); av = input('IV AES (16B): ').encode()
    ct, fk, fv = aes256_cbc_encrypt(pt, ak, av)
    print('Clave AES (hex):', fk.hex(), '\nIV AES (hex):', fv.hex(), '\nCifrado AES (hex):', ct.hex(),
          '\nDescifrado AES:', aes256_cbc_decrypt(ct, fk, fv).decode())

    print('\n3DES')
    tk = input('Key 3DES (24B): ').encode(); tv = input('IV 3DES (8B): ').encode()
    ct, fk, fv = tdes_cbc_encrypt(pt, tk, tv)
    print('Clave 3DES (hex):', fk.hex(), '\nIV 3DES (hex):', fv.hex(), '\nCifrado 3DES (hex):', ct.hex(),
          '\nDescifrado 3DES:', tdes_cbc_decrypt(ct, fk, fv).decode())
