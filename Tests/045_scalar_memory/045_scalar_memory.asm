; Process start entry_point = 0x401000
401000: mov rax,-1
401010: mov [0x2000],rax
401020: movq xmm0,rax
401030: movddup xmm0,xmm0
401040: movss xmm0,[0x2000]
401050: movss [0x3000],xmm0
401060: vmovsd xmm1,[0x2000]
401070: vmovhps [0x3010],xmm0
401080: vmovlps [0x3020],xmm1
401090: movhlps xmm1,xmm0
