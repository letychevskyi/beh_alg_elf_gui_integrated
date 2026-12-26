; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: vmovddup xmm1,xmm0
401030: vmovsldup xmm2,xmm0
401040: vmovshdup xmm3,xmm0
