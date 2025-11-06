#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab 4 mínimo: DES, AES-256 y 3DES (CBC). Tamaños: DES k/iv=8, AES-256 k=32 iv=16, 3DES k=24 iv=8."""
from Crypto.Cipher import DES, AES, DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

def fit_key(k, n, algo=None):
	if len(k) < n: k += get_random_bytes(n - len(k))
	if len(k) > n: k = k[:n]
	if algo == '3des':
		k = DES3.adjust_key_parity(k)
		try: DES3.new(k, DES3.MODE_CBC, iv=b'\0'*8)
		except ValueError:
			while True:
				t = DES3.adjust_key_parity(get_random_bytes(n))
				try: DES3.new(t, DES3.MODE_CBC, iv=b'\0'*8); k = t; break
				except ValueError: pass
	return k

def fit_iv(iv, n):
	if len(iv)==0: return get_random_bytes(n)
	if len(iv)<n: return iv+get_random_bytes(n-len(iv))
	return iv[:n] if len(iv)>n else iv

def main():
	print("DES k=8 IV=8 | AES-256 k=32 IV=16 | 3DES k=24 IV=8 (CBC)")
	pt = input("Texto a cifrar: ").encode()

	print("\nDES"); k = fit_key(input("Key DES (8B): ").encode(), 8, 'des'); iv = fit_iv(input("IV DES (8B): ").encode(), 8)
	ct = DES.new(k, DES.MODE_CBC, iv=iv).encrypt(pad(pt, 8))
	print("Clave DES (hex):", k.hex(), "\nIV DES (hex):", iv.hex(), "\nCifrado DES (hex):", ct.hex(),
		  "\nDescifrado DES:", unpad(DES.new(k, DES.MODE_CBC, iv=iv).decrypt(ct), 8).decode())

	print("\nAES-256"); k = fit_key(input("Key AES-256 (32B): ").encode(), 32, 'aes'); iv = fit_iv(input("IV AES (16B): ").encode(), 16)
	ct = AES.new(k, AES.MODE_CBC, iv=iv).encrypt(pad(pt, 16))
	print("Clave AES (hex):", k.hex(), "\nIV AES (hex):", iv.hex(), "\nCifrado AES (hex):", ct.hex(),
		  "\nDescifrado AES:", unpad(AES.new(k, AES.MODE_CBC, iv=iv).decrypt(ct), 16).decode())

	print("\n3DES"); k = fit_key(input("Key 3DES (24B): ").encode(), 24, '3des'); iv = fit_iv(input("IV 3DES (8B): ").encode(), 8)
	ct = DES3.new(k, DES3.MODE_CBC, iv=iv).encrypt(pad(pt, 8))
	print("Clave 3DES (hex):", k.hex(), "\nIV 3DES (hex):", iv.hex(), "\nCifrado 3DES (hex):", ct.hex(),
		  "\nDescifrado 3DES:", unpad(DES3.new(k, DES3.MODE_CBC, iv=iv).decrypt(ct), 8).decode())

if __name__ == "__main__":
	main()

