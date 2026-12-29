def extract_raw_flag_area(file_path, search_string):
    pattern = search_string.encode('ascii')
    with open(file_path, "rb") as f:
        data = f.read()
        offset = data.find(pattern)
        if offset != -1:
            # Extract 64 bytes starting right AFTER the word "Flag"
            start_extract = offset + len(pattern)
            raw_bytes = data[start_extract : start_extract + 150]
            
            print(f"Raw hex after 'Flag':")
            print(raw_bytes.hex(' '))
            
            # Print as a list for our decoder
            print("\nPython list format:")
            print(list(raw_bytes))

extract_raw_flag_area("./libgame.so", "Flag")