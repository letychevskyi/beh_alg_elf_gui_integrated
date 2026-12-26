; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: mov [0x2000],rax
401030: vmovrsb xmm1,[0x2000]
401040: vmovrsw xmm2,[0x2000]
401050: vmovrsd xmm3,[0x2000]
401060: vmovrsq xmm4,[0x2000]
