; Process start entry_point = 0x401000
401000: mov eax,0x1234
401010: movnti [0x2000],eax
401020: movdiri [0x203c],eax
401030: mov rdi,0x3000
401040: movdir64b rdi,[0x2000]
401050: movrs ebx,[rdi+0x3c]
