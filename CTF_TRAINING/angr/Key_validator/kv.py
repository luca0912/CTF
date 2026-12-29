from pwn import *
import base64
import io
import angr
import claripy

HOST = 'svtctf.m0lecon.it'
PORT = 13448

number = 30

conn = remote(HOST, PORT)

for i in range(number):

    print(conn.recvuntil(b"-----BEGIN BINARY-----"))

    r_i = conn.recvuntil(b"-----END BINARY-----", drop=True)

    binary_content = r_i.strip().replace(b'\n', b'').replace(b'\r', b'')
    # print(binary_content) 

    decoded_text = base64.b64decode(binary_content)

    # print(conn.recvuntil(b"key: ").decode())

    binary_stream = io.BytesIO(decoded_text)

    ################################### angr code

    p = angr.Project(binary_stream, auto_load_libs=False)

    user_key = claripy.BVS('user_key', 16 * 8)

    state = p.factory.entry_state(stdin=user_key)

    user_key_addr = p.loader.find_symbol('user_key').rebased_addr

    state.memory.store(user_key_addr, user_key)

    state.options.add(angr.options.LAZY_SOLVES) # Instead of checking if a state is reachable at every single step, 
                                                # it assumes the path is feasible and keeps moving forward. 
                                                # It only invokes the solver when it absolutely must

    class IsAlnumHook(angr.SimProcedure):
        def run(self):
            # print("[+] Custom is_alnum called!")
            
            table_addr = p.loader.find_symbol('table.0').rebased_addr
            table_data = self.project.loader.memory.load(table_addr, 256)
            valid_targets = [i for i, val in enumerate(table_data) if val == 1]
            
            # print(f"[+] Valid table entries: {len(valid_targets)}")
            
            transformed_addr = p.loader.find_symbol('transformed_key').rebased_addr
            for i in range(16):
                b = self.state.memory.load(transformed_addr + i, 1)
                self.state.add_constraints(claripy.Or(*(b == val for val in valid_targets)))
                
            return 1


    is_alnum_addr = p.loader.find_symbol('is_alnum').rebased_addr

    p.hook(is_alnum_addr, IsAlnumHook())

    sm = p.factory.simulation_manager(state)
    sm.use_technique(angr.exploration_techniques.Veritesting()) # Veritesting is a technique that combines Static Analysis with Symbolic Execution
                                                                # it looks at a "block" of code 
                                                                # and tries to resolve all the internal branches mathematically as a single formula.

    sm.explore(find=lambda s: b"Valid key" in s.posix.dumps(1), avoid=lambda s: b"Invalid key" in s.posix.dumps(1))

    # print(sm)

    if sm.found:
        result = sm.found[0].solver.eval(user_key, cast_to=bytes)
        print(f"\n[+] KEY: {result}")
    else:
        print("[-] No solution found")

    ###################################
    conn.send(result)
    print(conn.recvline())
    print(conn.recvline())
    time.sleep(0.2)


print(conn.recv(1024).decode())