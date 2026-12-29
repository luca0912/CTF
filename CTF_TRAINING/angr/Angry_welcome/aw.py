from pwn import *
import base64
import io
import angr

HOST = 'svtctf.m0lecon.it'
PORT = 13457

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

    ###################################### angr code

    p = angr.Project(binary_stream, load_options={"auto_load_libs": False})

    sm = p.factory.simulation_manager(p.factory.entry_state())

    sm.explore(find=lambda s: b"OK" in s.posix.dumps(1))

    result = sm.found[0].posix.dumps(0)
    print(result)

    #########################################

    conn.send(result)
    print(conn.recvline())
    print(conn.recvline())
    time.sleep(0.2)


print(conn.recv(1024).decode())