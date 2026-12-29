import angr
import claripy

p = angr.Project('./useless_function', auto_load_libs=False)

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

result = sm.found[0].posix.dumps(0)

print(result)

