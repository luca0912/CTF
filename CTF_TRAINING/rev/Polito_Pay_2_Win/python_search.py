
def find_string_ascii_context(file_path, search_string):
    pattern = search_string.encode('ascii')
    
    try:
        with open(file_path, "rb") as f:
            data = f.read()
            offset = data.find(pattern)
            
            if offset != -1:
                print(f"[*] Found '{search_string}' at {hex(offset)}")
                print("=" * 50)

                # Calculate bounds for 100 bytes before and 100 after
                start = 0
                end = min(len(data), offset + len(pattern) + 1000)
                
                # Extract the segment
                context_data = data[start:end]

                # Convert the entire block to ASCII
                # We replace non-printable bytes with '.' to keep alignment
                ascii_view = "".join(chr(b) if 32 <= b <= 126 else "." for b in context_data)

                # Print in rows of 50 characters for better readability
                for i in range(0, len(ascii_view), 50):
                    print(ascii_view[i:i+50])
                
                print("=" * 50)
            else:
                print(f"[!] String '{search_string}' not found.")
                
    except Exception as e:
        print(f"Error: {e}")

# Run it
find_string_ascii_context("./libgame.so", "Flag")