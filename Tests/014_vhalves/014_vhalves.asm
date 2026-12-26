; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: mov [0x2000],rax
401030: vmovhps xmm1,xmm0,[0x2000]
401040: vmovhpd xmm2,xmm0,[0x2000]
401050: vmovlps xmm3,xmm0,[0x2000]
401060: vmovlpd xmm4,xmm0,[0x2000]
401070: vmovhlps xmm5,xmm0,xmm1
401080: vmovlhps xmm6,xmm0,xmm1
