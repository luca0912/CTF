import angr
import claripy

p = angr.Project('./output.bin', auto_load_libs=False)

# 1. Use entry_state so the program starts naturally (handles fgets etc.)
# We still use a symbolic variable for the key because we need to extract it later
user_key = claripy.BVS('user_key', 16 * 8)
state = p.factory.entry_state(stdin=user_key)

sm = p.factory.simulation_manager(state)

# 2. FIND the address where the validation logic happens
# Instead of searching for "Success", find the address of the table check
check_addr = p.loader.find_symbol('transform').rebased_addr + 0x4c 

print("[*] Searching for the validation check...")
sm.explore(find=check_addr)

if sm.found:
    s = sm.found[0]
    print("[+] Reached validation. Now forcing the 'True' path...")
    
    # 3. Instead of letting the code run the check, we ADD the check to the solver
    table_addr = p.loader.find_symbol('table.0').rebased_addr
    table_data = p.loader.memory.load(table_addr, 256)
    valid_targets = [i for i, val in enumerate(table_data) if val == 1]
    
    transformed_addr = p.loader.find_symbol('transformed_key').rebased_addr
    for i in range(16):
        b = s.memory.load(transformed_addr + i, 1)
        # We tell the solver: "Whatever path you take, these bytes MUST be valid"
        s.add_constraints(claripy.Or(*(b == val for val in valid_targets)))

    # 4. Now find the final "Correct!" print address
    sm.explore(find=lambda s: b"Valid key" in s.posix.dumps(1), avoid=lambda s: b"Invalid key" in s.posix.dumps(1))
    
    if sm.found:
        final_state = sm.found[0]
        result = final_state.solver.eval(user_key, cast_to=bytes)
        print(f"KEY: {result}")

