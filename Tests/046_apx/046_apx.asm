; Process start entry_point = 0x401000
401000: mov r16,-1
401010: mov r17,0x1234
401020: mov [0x2000],r17
401030: mov r18,0x2000
401040: cfcmovne r19w,[r18]
401050: cfcmove r16w,[r18]
401060: cmovne r20,r16,[r18]
401070: cfcmove r21,r17,[r18]
401080: cfcmove [r18],r16
