#!/usr/bin/env python3
from pwn import *
import ctypes
import time

# Load C library
libc = ctypes.CDLL("libc.so.6")

# Connection
HOST = 'svtctf.m0lecon.it'
PORT = 13463

io = remote(HOST, PORT)

# Seed and predict: the issue is caused by a wrong generation of the seed
# So if I do it in the proper moment, the seed of the server and mine are equal and so the number will be equal
libc.srand(int(time.time()))
predicted = libc.rand()

print(io.recv(timeout=2).decode())

print(f"Predicted: {predicted}")

# Send prediction
io.sendline(str(predicted).encode())

print(io.recv(timeout=2).decode())

io.sendline(str(predicted).encode())

# Get result
io.interactive()

io.close()