from pwn import *
import base64
import io
import angr
import claripy

HOST = 'svtctf.m0lecon.it'
PORT = 13413

number = 30

conn = remote(HOST, PORT)

for i in range(number):

    print(conn.recvuntil(b"-----BEGIN BINARY-----"))

    r_i = conn.recvuntil(b"-----END BINARY-----", drop=True)

    binary_content = r_i.strip().replace(b'\n', b'').replace(b'\r', b'')
    # print(binary_content) 

    decoded_text = base64.b64decode(binary_content)

    print(conn.recvuntil(b"data:\n").decode())

    binary_stream = io.BytesIO(decoded_text)

    ################################### angr code

    project = angr.Project(binary_stream, auto_load_libs=False)
    win_address = project.loader.find_symbol('win').rebased_addr

    symbolic_input = claripy.BVS("input", 32*8)
    initial_state = project.factory.entry_state(stdin=symbolic_input, args=['output.bin'])
    initial_state.options.add('SYMBOL_FILL_UNCONSTRAINED_MEMORY')   # treat memory and register as symbolic variable instead of all zeros
    initial_state.options.add('SYMBOL_FILL_UNCONSTRAINED_REGISTERS')

    initial_state.solver.add(symbolic_input.get_byte(4) == 0)   # otherwise it does not reach the end of the function 

    simulation = project.factory.simgr(initial_state, save_unconstrained=True)  # usually unconstrained are throws away but in this case we need them
    simulation.explore()

    if simulation.unconstrained:
        solution_state = simulation.unconstrained[0]
        if solution_state.solver.symbolic(solution_state.regs.pc):  # check if the pc register depends on the input
            solution_state.add_constraints(solution_state.regs.rip == win_address)
            result = solution_state.solver.eval(symbolic_input, cast_to=bytes)
            print('input:', result)
    else:
        print("No solution found")

    ###################################
    conn.sendline(result)
    print(conn.recvline())
    print(conn.recvline())
    time.sleep(0.2)


print(conn.recv(1024).decode())