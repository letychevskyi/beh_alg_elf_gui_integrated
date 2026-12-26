; Process start entry_point = 0x401000
401000: mov eax,0x1234
401010: movq mm1,rax
401020: fcmovb st(0),st(1)
401030: fcmovnb st(0),st(1)
401040: fcmove st(0),st(1)
401050: fcmovne st(0),st(1)
401060: fcmovbe st(0),st(1)
401070: fcmovnbe st(0),st(1)
401080: fcmovu st(0),st(1)
401090: fcmovnu st(0),st(1)
