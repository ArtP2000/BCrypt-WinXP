/*
 * symcrypt_mingw.h - force-included into the SymCrypt sources for MinGW-w64
 *
 * Wine builds SymCrypt against its own headers, which provide a few things
 * that the mingw-w64 headers lack. This file adds them.
 */

#ifndef SYMCRYPT_MINGW_H
#define SYMCRYPT_MINGW_H

/* SAL annotation (Wine's sal.h defines it as empty) */
#ifndef _Analysis_noreturn_
#define _Analysis_noreturn_
#endif

#ifdef __x86_64__
/*
 * MSVC intrinsic used by SymCryptAtomicCas128Relaxed (lib/sc_lib.h);
 * Wine's winnt.h implements it the same way.
 */
static __inline__ __attribute__((always_inline)) unsigned char
_InterlockedCompareExchange128( volatile long long *dest, long long xchg_high, long long xchg_low,
                                long long *compare )
{
    unsigned char ret;
    __asm__ __volatile__( "lock cmpxchg16b %0; setz %b2"
                          : "+m" (*(volatile long long (*)[2])dest), "=a" (compare[0]), "=q" (ret),
                            "=d" (compare[1])
                          : "1" (compare[0]), "3" (compare[1]), "c" (xchg_high), "b" (xchg_low)
                          : "memory", "cc" );
    return ret;
}
#endif

#endif /* SYMCRYPT_MINGW_H */
