#pragma once

namespace oxen {

/// While alive, makes the x87 FPU round each arithmetic result to double (53-bit) precision rather
/// than its default extended (64-bit) precision; the previous control word is restored on
/// destruction.
///
/// Consensus values computed with doubles must round exactly as plain IEEE double arithmetic
/// (x86-64's SSE2, ARM, ...) rounds them.  32-bit x86 does double arithmetic on the x87 unless
/// built with SSE2 math, and extended precision changes such results: on mainnet it gets the
/// pre-HF13 staking requirement wrong at 483 heights, the HF8-HF14 base block reward at one, and
/// the LWMA difficulty at two.  At 53-bit precision each x87 operation is rounded once, to double,
/// as SSE2 rounds it.  Only the precision control bits change (the rounding mode and exception
/// masks are kept), and the guard does nothing anywhere but 32-bit x86 using the x87 for doubles.
///
/// The compiler doesn't know that floating point results depend on the control word, so it may move
/// the arithmetic to before the guard takes effect or after it ends.  Pass the inputs of the
/// guarded computation through `fence` after constructing the guard, and its results through
/// `fence` before the guard goes out of scope: the arithmetic, which depends on the former and
/// feeds the latter, is then pinned between them.
class x87_double_precision {
#if defined(__i386__) && !defined(__SSE2_MATH__) && (defined(__GNUC__) || defined(__clang__))
    unsigned short saved_;

  public:
    x87_double_precision() {
        asm volatile("fnstcw %0" : "=m"(saved_));
        // Precision control is bits 8-9 of the control word; 0b10 selects 53 bits.
        const unsigned short cw = (saved_ & ~0x0300) | 0x0200;
        asm volatile("fldcw %0" : : "m"(cw) : "memory");
    }
    ~x87_double_precision() { asm volatile("fldcw %0" : : "m"(saved_) : "memory"); }

    template <typename T>
    static void fence(T& value) {
        asm volatile("" : "+m"(value));
    }
#else
  public:
    x87_double_precision() = default;

    template <typename T>
    static void fence(T&) {}
#endif

    x87_double_precision(const x87_double_precision&) = delete;
    x87_double_precision& operator=(const x87_double_precision&) = delete;
};

}  // namespace oxen
