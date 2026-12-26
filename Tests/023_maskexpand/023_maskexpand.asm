; Process start entry_point = 0x401000
401000: movabs rax,0x8877665544332211
401010: movq xmm0,rax
401020: vpmovb2m k1,xmm0
401030: vpmovw2m k2,xmm0
401040: vpmovd2m k3,xmm0
401050: vpmovq2m k4,xmm0
401060: vpmovm2b xmm1,k1
401070: vpmovm2w xmm2,k2
401080: vpmovm2d xmm3,k3
401090: vpmovm2q xmm4,k4
