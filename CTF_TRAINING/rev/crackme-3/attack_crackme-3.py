import angr

p = angr.Project("./crackme-3", load_options={"auto_load_libs": False})

sm = p.factory.simulation_manager(p.factory.entry_state())

sm.explore(find=lambda s: b"Correct!" in s.posix.dumps(1))

print(sm.found[0].posix.dumps(0))  # WARNING: it takes a minute more or less