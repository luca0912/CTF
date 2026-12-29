# open ghidra and search for PyInstaller and error string
# PyInstaller is a tool that packages a Python application and all its dependencies into a single executable file
# It is used so that a user can run your program without needing to install Python or any external libraries

# command: python pyinstxtractor.py hidden || after installing pip install pyinstaller
# pyinstxtractor.py (often called PyInstaller Extractor) is a specialized decompression tool 
# designed to perform "reverse surgery" on a PyInstaller executable

# https://pylingual.io/
# upload the chall.pyc file and deassemble it 

key = [198, 163, 113, 153, 204, 79, 133, 227, 8, 76, 110, 256, 13, 227, 150, 39, 33, 128, 7, 85, 144, 64, 212, 84, 113, 154, 217, 162, 190, 18, 248, 20, 67, 30, 2, 140, 119, 213, 38, 99, 204, 137, 48, 121, 66, 12, 177, 194, 86]
enc_flag = [181, 213, 5, 226, 191, 124, 230, 150, 122, 37, 89, 377, 82, 212, 254, 85, 17, 245, 96, 61, 207, 112, 182, 50, 4, 233, 186, 215, 204, 107, 207, 109, 28, 47, 113, 211, 25, 229, 17, 60, 249, 236, 83, 12, 48, 101, 134, 187, 43]

flag = ""
for i in range(len(enc_flag)):
    flag += chr(key[i] ^ enc_flag[i])

print(flag)