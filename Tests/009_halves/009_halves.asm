; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: mov [0x2000],rax
401030: movhps xmm1,[0x2000]
401040: movhpd xmm2,[0x2000]
401050: movlps xmm3,[0x2000]
401060: movlpd xmm4,[0x2000]
401070: movhlps xmm5,xmm1
401080: movlhps xmm6,xmm1
