import angr
import claripy

p = angr.Project('./output.bin', auto_load_libs=False)

user_key = claripy.BVS('user_key', 16 * 8)

state = p.factory.entry_state(stdin=user_key)

user_key_addr = p.loader.find_symbol('user_key').rebased_addr

state.memory.store(user_key_addr, user_key)

state.options.add(angr.options.LAZY_SOLVES)

class IsAlnumHook(angr.SimProcedure):
    def run(self):
        print("[+] Custom is_alnum called!")
        
        table_addr = p.loader.find_symbol('table.0').rebased_addr
        table_data = self.project.loader.memory.load(table_addr, 256)
        valid_targets = [i for i, val in enumerate(table_data) if val == 1]
        
        print(f"[+] Valid table entries: {len(valid_targets)}")
        
        transformed_addr = p.loader.find_symbol('transformed_key').rebased_addr
        for i in range(16):
            b = self.state.memory.load(transformed_addr + i, 1)
            self.state.add_constraints(claripy.Or(*(b == val for val in valid_targets)))
        
        return 1


is_alnum_addr = p.loader.find_symbol('is_alnum').rebased_addr

p.hook(is_alnum_addr, IsAlnumHook())

sm = p.factory.simulation_manager(state)
sm.use_technique(angr.exploration_techniques.Veritesting())

sm.explore(find=lambda s: b"Valid key" in s.posix.dumps(1), avoid=lambda s: b"Invalid key" in s.posix.dumps(1))

print(sm)

if sm.found:
    result = sm.found[0].solver.eval(user_key, cast_to=bytes)
    print(f"\n[+] KEY: {result}")
else:
    print("[-] No solution found")