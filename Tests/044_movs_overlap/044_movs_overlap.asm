; Process start entry_point = 0x401000
401000: mov word ptr [0x2000],0x1234
401010: mov esi,0x2000
401020: mov edi,0x2001
401030: mov ecx,3
401040: rep movs byte ptr [rdi],byte ptr [rsi]
