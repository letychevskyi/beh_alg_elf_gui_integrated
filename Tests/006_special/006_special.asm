; Process start entry_point = 0x401000
401000: mov eax,0x20
401010: mov ds,ax
401020: mov ebx,ds
401030: mov dr0,rax
401040: mov rcx,dr0
401050: mov cr3,rax
401060: mov rdx,cr3
401070: mov [0x2000],rax
401080: bndmov bnd1,[0x2000]
401090: bndmov [0x3000],bnd1
4010a0: tilemovrow zmm1,tmm0,0
4010b0: tilemovrow zmm2,tmm1,eax
