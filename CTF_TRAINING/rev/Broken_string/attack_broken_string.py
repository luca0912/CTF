# Read the entire file
with open('broken_string', 'rb') as f:
    data = f.read()

# Pattern to search for
pattern = b"\x73\x76\x74"

# Find all occurrences
offset = 0

offset = data.find(pattern)

# Show some context (10 bytes before and after)
start = max(0, offset-70)
end = min(len(data), offset + len(pattern) + 60)
context = data[start:end]
# print(f"  Context: {context.hex()}")
print(f"  ASCII: {repr(context)}")

print("svt{brok3n_bu7_n0t_b3aten}")

# svt{brok3n_bu7_n0t_b3aten}



