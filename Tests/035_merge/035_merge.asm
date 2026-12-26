; Process start entry_point = 0x401000
401000: mov rax,-1
401010: movq xmm0,rax
401020: movddup xmm1,xmm0
401030: mov ecx,2
401040: kmovw k1,ecx
401050: vmovdqu32 xmm1{k1},xmm2
401060: vmovss xmm3{k1}{z},xmm0,xmm2
401070: vmovddup xmm4{k1}{z},xmm0
401080: movdqu [0x2000],xmm1
401090: vmovdqu32 [0x2000]{k1},xmm0
