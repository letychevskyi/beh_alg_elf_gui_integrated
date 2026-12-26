; Process start entry_point = 0x401000
401000: movabs rax,0x123456789abcdef0
401010: mov [0x2000],rax
401020: mov rdi,0x3000
401030: mov rsi,0x2000
401040: mov ecx,2
401050: rep movsw
401060: mov ecx,1
401070: rep movsd
401080: mov ecx,1
401090: mov esi,0x2000
4010a0: rep movsq
4010b0: rep movsb
