from pwn import *
import base64
import io
import angr

HOST = 'svtctf.m0lecon.it'
PORT = 13498

number = 30

conn = remote(HOST, PORT)

for i in range(number):

    print(conn.recvuntil(b"-----BEGIN BINARY-----"))

    r_i = conn.recvuntil(b"-----END BINARY-----", drop=True)

    binary_content = r_i.strip().replace(b'\n', b'').replace(b'\r', b'')
    # print(binary_content) 

    decoded_text = base64.b64decode(binary_content)

    print(conn.recvuntil(b"key: ").decode())

    binary_stream = io.BytesIO(decoded_text)

    ################################### angr code

    p = angr.Project(binary_stream, auto_load_libs=False)

    useless_func_addr = p.loader.find_symbol('useless_function').rebased_addr

    # Define a hook function
    def skip_useless(state):
        print(f"--> Hook triggered at {hex(state.addr)}. Forcing exit...")
        # This pops the return address off the stack and puts it into the instruction pointer (RIP)
        state.regs.rax = 0 # set return value to 0
        state.regs.rip = state.stack_pop() # IMPORTANT because it calls a return

    p.hook(useless_func_addr, skip_useless)

    state = p.factory.entry_state()
    sm = p.factory.simulation_manager(state)

    sm.explore(find=lambda s: b"Correct!" in s.posix.dumps(1))

    result = s.posix.dumps(1)
    print(result)

    ###################################
    conn.send(result)
    print(conn.recvline())
    print(conn.recvline())
    time.sleep(0.2)


print(conn.recv(1024).decode())