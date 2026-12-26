; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: mov rdi,0x2000
401030: movq mm1,rax
401040: maskmovq mm1,mm1
401050: mov rdi,0x2010
401060: maskmovdqu xmm0,xmm0
401070: mov rdi,0x2020
401080: vmaskmovdqu xmm0,xmm0
