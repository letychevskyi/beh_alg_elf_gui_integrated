; Process start entry_point = 0x401000
401000: mov rsi,0x2000
401010: mov rdi,0x3000
401020: movabs rax,0x1122334455667788
401030: mov [rsi],rax
401040: mov [rsi+8],rax
401050: movsb
401060: movsw
401070: movsd
401080: movsq
401090: mov rcx,2
4010a0: rep movsb
