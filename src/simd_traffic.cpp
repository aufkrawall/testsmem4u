#include "MemoryTestKernels.h"
#include <algorithm>
#if defined(__SSE2__) || defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

namespace testsmem4u::simd {

void fill_modulo20(uint64_t* memory, size_t count, size_t protected_offset, uint64_t value) {
    const size_t prefix = std::min(count, protected_offset);
    std::fill(memory, memory + prefix, value);
#if defined(__AVX512F__)
    const __m512i wide = _mm512_set1_epi64(static_cast<long long>(value));
#elif defined(__AVX2__)
    const __m256i wide = _mm256_set1_epi64x(static_cast<long long>(value));
#endif
#if defined(__SSE2__) || defined(__x86_64__) || defined(_M_X64)
    const __m128i pair = _mm_set1_epi64x(static_cast<long long>(value));
#endif
    for (size_t protected_idx = protected_offset; protected_idx < count; protected_idx += 20) {
        auto* span = memory + protected_idx + 1;
        const size_t remaining = count - protected_idx - 1;
        if (remaining < 19) {
            std::fill(span, span + remaining, value);
            break;
        }
        // Exactly nineteen cached stores' worth of data, with no masked
        // read/modify/write of the protected word in either neighbour.
#if defined(__AVX512F__)
        _mm512_storeu_si512(span, wide);
        _mm512_storeu_si512(span + 8, wide);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(span + 16), pair);
        span[18] = value;
#elif defined(__AVX2__)
        for (size_t i = 0; i < 16; i += 4) _mm256_storeu_si256(reinterpret_cast<__m256i*>(span + i), wide);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(span + 16), pair);
        span[18] = value;
#elif defined(__SSE2__) || defined(__x86_64__) || defined(_M_X64)
        for (size_t i = 0; i < 18; i += 2) _mm_storeu_si128(reinterpret_cast<__m128i*>(span + i), pair);
        span[18] = value;
#else
        std::fill(span, span + 19, value);
#endif
    }
}

namespace {

unsigned verifyLineScalar(const uint64_t* line, size_t words, uint64_t first, uint64_t step, uint64_t* observed) {
    unsigned mismatches = 0;
    for (size_t k = 0; k < words; ++k) {
        observed[k] = *static_cast<const volatile uint64_t*>(line + k);
        if (observed[k] != first + k * step) mismatches |= 1U << k;
    }
    return mismatches;
}

} // namespace

unsigned verify_line_linear(const uint64_t* line, size_t words, uint64_t first, uint64_t step, uint64_t* observed) {
    if (words != kLineWords) return verifyLineScalar(line, words, first, step, observed);
#if defined(__AVX512F__)
    const auto at = [&](uint64_t k) { return static_cast<long long>(first + k * step); };
    const __m512i actual = _mm512_loadu_si512(line);
    const __m512i want = _mm512_set_epi64(at(7), at(6), at(5), at(4), at(3), at(2), at(1), at(0));
    const unsigned mismatches = _mm512_cmpneq_epi64_mask(actual, want);
    if (mismatches) _mm512_storeu_si512(observed, actual);
    return mismatches;
#elif defined(__AVX2__)
    const auto at = [&](uint64_t k) { return static_cast<long long>(first + k * step); };
    const __m256i low = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(line));
    const __m256i high = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(line + 4));
    const __m256i want_low = _mm256_set_epi64x(at(3), at(2), at(1), at(0));
    const __m256i want_high = _mm256_add_epi64(want_low, _mm256_set1_epi64x(static_cast<long long>(4 * step)));
    const __m256i equal_low = _mm256_cmpeq_epi64(low, want_low);
    const __m256i equal_high = _mm256_cmpeq_epi64(high, want_high);
    const unsigned equal = static_cast<unsigned>(_mm256_movemask_pd(_mm256_castsi256_pd(equal_low))) |
                           static_cast<unsigned>(_mm256_movemask_pd(_mm256_castsi256_pd(equal_high))) << 4;
    if (equal == 0xFFU) return 0;
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(observed), low);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(observed + 4), high);
    return equal ^ 0xFFU;
#else
    // Pre-AVX2 builds: eight word loads of one already-fetched line are cheap
    // next to the DRAM access that fetched it.
    return verifyLineScalar(line, words, first, step, observed);
#endif
}

void store_line_linear(uint64_t* line, size_t words, uint64_t first, uint64_t step) {
    for (size_t k = 0; k < words; ++k) line[k] = first + k * step;
}

} // namespace testsmem4u::simd
