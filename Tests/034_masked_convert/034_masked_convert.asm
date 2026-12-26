; Process start entry_point = 0x401000
401000: mov rax,-1
401010: movq xmm0,rax
401020: mov ecx,5
401030: kmovw k1,ecx
401040: vpmovsxbd xmm1{k1}{z},xmm0
401050: vpmovzxbd xmm2{k1}{z},xmm0
401060: vpmovdb xmm3{k1}{z},xmm0
401070: vpmovsdb xmm4{k1}{z},xmm0
401080: mov dword ptr [0x2000],0x12345678
401090: vpmovusdb [0x2000]{k1},xmm0
