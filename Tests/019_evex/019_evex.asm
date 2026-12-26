; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: mov ecx,5
401030: kmovw k1,ecx
401040: vmovddup xmm0,xmm0
401050: mov rdi,0x2000
401060: vmovdqu32 [rdi]{k1},xmm0
401070: vmovdqa32 xmm1{k1}{z},xmm0
401080: vmovdqa64 xmm2{k1}{z},xmm0
401090: vmovdqu8 xmm3{k1}{z},xmm0
4010a0: vmovdqu16 xmm4{k1}{z},xmm0
4010b0: vmovdqu32 xmm5{k1}{z},xmm0
4010c0: vmovdqu64 xmm6{k1}{z},xmm0
