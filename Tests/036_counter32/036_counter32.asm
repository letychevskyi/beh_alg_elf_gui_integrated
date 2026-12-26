; Process start entry_point = 0x401000
401000: mov rsi,0x2000
401010: mov rdi,0x3000
401020: mov word ptr [rsi],0x1234
401030: mov ecx,2
401040: addr32 rep movsb
