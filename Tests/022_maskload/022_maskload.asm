; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: mov [0x2000],rax
401030: vmaskmovps xmm1,xmm0,[0x2000]
401040: vmaskmovpd xmm2,xmm0,[0x2000]
401050: vpmaskmovd xmm3,xmm0,[0x2000]
401060: vpmaskmovq xmm4,xmm0,[0x2000]
