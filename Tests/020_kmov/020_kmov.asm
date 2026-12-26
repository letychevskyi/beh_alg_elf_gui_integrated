; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: kmovb k1,eax
401030: kmovw k2,eax
401040: kmovd k3,eax
401050: kmovq k4,rax
401060: vpcmov xmm1,xmm0,xmm2,xmm0
