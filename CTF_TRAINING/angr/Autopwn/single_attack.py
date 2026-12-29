import angr
import claripy

project = angr.Project('output.bin', auto_load_libs=False)
win_address = project.loader.find_symbol('win').rebased_addr

symbolic_input = claripy.BVS("input", 32*8)
initial_state = project.factory.entry_state(stdin=symbolic_input, args=['output.bin'])
initial_state.options.add('SYMBOL_FILL_UNCONSTRAINED_MEMORY')
initial_state.options.add('SYMBOL_FILL_UNCONSTRAINED_REGISTERS')

initial_state.solver.add(symbolic_input.get_byte(4) == 0)

simulation = project.factory.simgr(initial_state, save_unconstrained=True)
simulation.explore()

if simulation.unconstrained:
    solution_state = simulation.unconstrained[0]
    if solution_state.solver.symbolic(solution_state.regs.pc):
        solution_state.add_constraints(solution_state.regs.rip == win_address)
        
        

        solution = solution_state.solver.eval(symbolic_input, cast_to=bytes)
        print('input:', solution)
else:
    print("No solution found")