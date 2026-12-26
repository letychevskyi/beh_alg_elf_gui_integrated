; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: movd ebx,xmm0
401030: vmovd xmm1,ebx
401040: vmovq xmm2,rax
401050: vmovw xmm3,eax
401060: movss xmm2,xmm1
401070: movsd xmm4,xmm2
401080: vmovss xmm5,xmm2,xmm3
401090: vmovsd xmm6,xmm3,xmm2
4010a0: vmovsh xmm7,xmm0,xmm1
