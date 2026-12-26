; Process start entry_point = 0x401000
401000: mov rax,-1
401010: mov ebx,7
401020: mov dword ptr [0x2000],9
401030: cmove eax,ebx
401040: cmovne ecx,[0x2000]
401050: cmove edx,ebx,[0x2000]
401060: cfcmovne r8d,ebx,[0x2000]
401070: cfcmove ebx,[0x2000]
401080: cfcmovne [0x2004],ecx
