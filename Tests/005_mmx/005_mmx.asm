; Process start entry_point = 0x401000
401000: mov eax,0x1234
401010: movd mm1,eax
401020: movq2dq xmm1,mm1
401030: movdq2q mm2,xmm1
401040: fcmovne st(0),st(1)
401050: movntq [0x2000],mm2
