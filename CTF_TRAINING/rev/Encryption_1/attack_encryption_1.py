
#obtain using ghidra

        #                      flag                                            XREF[2]:     Entry Point(*), 
        #                                                                                   check_flag:0040114b(*)  
        # 00404030 73 76 74        undefine
        #          7b 6a 75 
        #          35 74 5f 
        #    00404030 73              undefined173h                     [0]                               XREF[2]:     Entry Point(*), 
        #                                                                                                              check_flag:0040114b(*)  
        #    00404031 76              undefined176h                     [1]
        #    00404032 74              undefined174h                     [2]
        #    00404033 7b              undefined17Bh                     [3]
        #    00404034 6a              undefined16Ah                     [4]
        #    00404035 75              undefined175h                     [5]
        #    00404036 35              undefined135h                     [6]
        #    00404037 74              undefined174h                     [7]
        #    00404038 5f              undefined15Fh                     [8]
        #    00404039 70              undefined170h                     [9]
        #    0040403a 6c              undefined16Ch                     [10]
        #    0040403b 34              undefined134h                     [11]
        #    0040403c 69              undefined169h                     [12]
        #    0040403d 6e              undefined16Eh                     [13]
        #    0040403e 5f              undefined15Fh                     [14]
        #    0040403f 76              undefined176h                     [15]
        #    00404040 34              undefined134h                     [16]
        #    00404041 6c              undefined16Ch                     [17]
        #    00404042 75              undefined175h                     [18]
        #    00404043 33              undefined133h                     [19]
        #    00404044 73              undefined173h                     [20]
        #    00404045 7d              undefined17Dh                     [21]

flag = b"\x73\x76\x74\x7b\x6a\x75\x35\x74\x5f\x70\x6c\x34\x69\x6e\x5f\x76\x34\x6c\x75\x33\x73\x7d"

print(flag.decode('ascii'))