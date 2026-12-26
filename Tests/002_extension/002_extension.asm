; Process start entry_point = 0x401000
401000: mov bl,0x80
401010: movzx eax,bl
401020: movsx ecx,bl
401030: movsx rdx,bl
401040: movsxd r8,ecx
401050: mov word ptr [0x2000],0x1234
401060: movbe si,word ptr [0x2000]
401070: movbe word ptr [0x2002],si
