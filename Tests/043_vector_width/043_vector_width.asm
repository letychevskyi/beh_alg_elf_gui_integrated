; Process start entry_point = 0x401000
401000: mov rax,-1
401010: mov [0x2038],rax
401020: vmovdqu64 zmm0,[0x2000]
401030: movaps xmm0,xmm1
401040: vmovdqu64 zmm2,zmm0
401050: vmovaps xmm0,xmm1
401060: vmovdqu ymm3,[0x2020]
401070: vmovdqu [0x3000],ymm3
