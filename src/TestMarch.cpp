#include "TestEngineInternal.h"
#include "MemoryTestKernels.h"
#include <array>

namespace testsmem4u {
namespace {

constexpr size_t march_words = 512;
// Fill granularity between cancellation checks (512 KiB).
constexpr size_t fill_words = size_t{64} * 1024;

// Streams the LFSR sequence over ptr[0..count) and returns the state after the
// last word. Stops early (returning a meaningless state) on cancellation.
uint64_t fillLfsr(TestContext& ctx, uint64_t* ptr, size_t count, uint64_t seed) {
    for (size_t i = 0; i < count && !ctx.shouldStop(); i += fill_words) {
        seed = simd::fill_lfsr(ptr + i, std::min(fill_words, count - i), seed);
    }
    return seed;
}

// A march has already overwritten the cell. Re-reading it cannot classify the
// original mismatch as persistent/transient; preserve and count the observation.
void reportMarchErrors(const MemoryRegion& region, uint64_t* ptr, size_t offset,
                       const uint64_t* expected, uint64_t uniform,
                       const std::vector<std::pair<uint64_t, uint64_t>>& errors,
                       size_t found, TestResult& res, TestContext& ctx, bool stop) {
    res.unverified_errors += found;
    for (const auto& error : errors) {
        LOG_ERROR_DETAIL("March (observed before overwrite)",
                         reportAddress(region, ptr + offset + error.first),
                         expected ? expected[error.first] : uniform, error.second);
    }
    if (found && stop) ctx.requestStop();
}

TestResult runMarch(TestContext& ctx, const MemoryRegion& region,
                    uint64_t seed, bool lfsr, bool stop) {
    TestResult res;
    VerificationProgress progress(ctx, res, region);
    auto* ptr = reinterpret_cast<uint64_t*>(region.base);
    const size_t count = region.size / sizeof(uint64_t);
    std::array<uint64_t, march_words> expected{};
    std::vector<std::pair<uint64_t, uint64_t>> errors;
    errors.reserve(128);
    const auto started = std::chrono::steady_clock::now();
    uint64_t end_seed = seed;
    if (lfsr) {
        end_seed = fillLfsr(ctx, ptr, count, seed);
    } else {
        simd::generate_pattern_uniform(ptr, count, seed, true);
    }
    simd::flush_after_streaming_fill(ptr, count * sizeof(uint64_t));
    testPhase(ctx, "March filled", region);

    // Forward read/write complement, backward read/write original, final read.
    // Direction applies inside each SIMD block as well as between blocks.
    for (int phase = 0; phase < 3 && !ctx.shouldStop(); ++phase) {
        testPhase(ctx, phase == 0 ? "March forward" : phase == 1 ? "March backward" : "March verify", region);
        uint64_t state = phase == 1 ? end_seed : seed;
        for (size_t done = 0; done < count && !ctx.shouldStop(); done += march_words) {
            const size_t n = std::min(march_words, count - done);
            const size_t offset = phase == 1 ? count - done - n : done;
            if (lfsr) state = simd::generate_lfsr_expected(expected.data(), n, state, phase == 1, phase == 1);
            errors.clear();
            const uint64_t uniform = phase == 1 ? ~seed : seed;
            const size_t found = lfsr ? simd::verify_words(ptr + offset, expected.data(), n,
                                                          errors, phase != 2, phase == 1)
                                      : simd::verify_uniform_words(ptr + offset, uniform, n,
                                                                  errors, phase != 2, phase == 1);
            if (phase != 2) {
                reportMarchErrors(region, ptr, offset, lfsr ? expected.data() : nullptr,
                                  uniform, errors, found, res, ctx, stop);
            } else {
                classifyAndLogErrors(region, ptr, errors, found, offset,
                                     [&](size_t k) { return lfsr ? expected[k - offset] : uniform; },
                                     res, ctx, "March (Final)", stop);
            }
            progress.addBytes(n * sizeof(uint64_t));
        }
        simd::flush_cache_region(ptr, count * sizeof(uint64_t));
        testPhase(ctx, phase == 0 ? "March inverted" : "March restored", region);
    }
    // The backward phase restored the original data and the final phase only read it.
    if (!ctx.shouldStop()) {
        res.residual = residualOf(lfsr ? ResidualPattern::Kind::LFSR : ResidualPattern::Kind::UNIFORM, seed, region);
    }
    LOG_DEBUG("March(%s seed=0x%016llx): offset=%zu words=%zu errors=%llu (unverified=%llu) in %.3fs%s",
              lfsr ? "LFSR-table" : "uniform-register", static_cast<unsigned long long>(seed),
              region.base_offset_bytes, count,
              static_cast<unsigned long long>(res.total_errors()),
              static_cast<unsigned long long>(res.unverified_errors),
              std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count(),
              ctx.shouldStop() ? " [stopped]" : "");
    return res;
}

} // namespace

#ifdef TESTSMEM4U_TESTING
uint64_t test_lfsr_next(uint64_t value) { return simd::lfsrNext(value); }
#endif

// Adds one march to the running total; the last one describes the data left behind
// (invalid if it was cancelled).
static void addMarch(TestResult& total, const TestResult& march) {
    total.merge(march);
    total.residual = march.residual;
}

TestResult TestEngine::runMovingInversion(TestContext& ctx, const MemoryRegion& region,
                                         const TestConfig& config, bool stop) {
    TestResult res;
    const uint32_t repeats = config.parameter ? config.parameter : 1;
    RepetitionProgress steps(ctx, repeats);
    for (uint32_t r = 0; r < repeats && !ctx.shouldStop(); ++r) {
        steps.begin(r);
        // Repetitions alternate a value and its complement; each pair gets a new
        // value (the first pair of pass 0 is the configured pattern).
        const uint64_t base = config.pattern_param0 ^ variationMask(config.variation, r / 2);
        addMarch(res, runMarch(ctx, region, (r & 1) ? ~base : base, false, stop));
    }
    return res;
}

TestResult TestEngine::runMovingInversionWalking(TestContext& ctx, const MemoryRegion& region,
                                                const TestConfig& config, bool stop) {
    TestResult res;
    const uint32_t repeats = config.parameter ? config.parameter : 1;
    RepetitionProgress steps(ctx, uint64_t{repeats} * 64);
    for (uint32_t r = 0; r < repeats && !ctx.shouldStop(); ++r) {
        for (unsigned bit = 0; bit < 64 && !ctx.shouldStop(); ++bit) {
            steps.begin(uint64_t{r} * 64 + bit);
            addMarch(res, runMarch(ctx, region, 1ULL << bit, false, stop));
        }
    }
    return res;
}

TestResult TestEngine::runMovingInversionLFSR(TestContext& ctx, const MemoryRegion& region,
                                             const TestConfig& config, bool stop) {
    TestResult res;
    const uint32_t repeats = config.parameter ? config.parameter : 1;
    RepetitionProgress steps(ctx, repeats);
    for (uint32_t r = 0; r < repeats && !ctx.shouldStop(); ++r) {
        steps.begin(r);
        const uint64_t seed = regionSeed(config.pattern_param0, region.base_offset_bytes, config.variation, r);
        addMarch(res, runMarch(ctx, region, seed, true, stop));
    }
    return res;
}

TestResult TestEngine::runLFSRPattern(TestContext& ctx, const MemoryRegion& region,
                                    const TestConfig& config, bool stop) {
    TestResult res;
    VerificationProgress progress(ctx, res, region);
    auto* ptr = reinterpret_cast<uint64_t*>(region.base);
    const size_t count = region.size / sizeof(uint64_t);
    const uint64_t seed = regionSeed(config.pattern_param0, region.base_offset_bytes, config.variation, 0);
    const auto started = std::chrono::steady_clock::now();
    fillLfsr(ctx, ptr, count, seed);
    simd::flush_after_streaming_fill(ptr, count * sizeof(uint64_t));
    testPhase(ctx, "LFSR filled", region);
    uint64_t state = seed;
    std::array<uint64_t, march_words> expected{};
    std::vector<std::pair<uint64_t, uint64_t>> errors;
    errors.reserve(128);
    for (size_t i = 0; i < count && !ctx.shouldStop(); i += march_words) {
        const size_t n = std::min(march_words, count - i);
        state = simd::generate_lfsr_expected(expected.data(), n, state);
        errors.clear();
        const size_t found = simd::verify_words(ptr + i, expected.data(), n, errors);
        classifyAndLogErrors(region, ptr, errors, found, i,
                             [&](size_t k) { return expected[k - i]; }, res, ctx, "LFSR", stop);
        progress.addBytes(n * sizeof(uint64_t));
    }
    if (!ctx.shouldStop()) res.residual = residualOf(ResidualPattern::Kind::LFSR, seed, region);
    LOG_DEBUG("LFSRPattern(seed=0x%016llx): offset=%zu words=%zu lanes=%zu errors=%llu in %.3fs%s",
              static_cast<unsigned long long>(seed), region.base_offset_bytes, count,
              simd::kLfsrGenerationLanes,
              static_cast<unsigned long long>(res.total_errors()),
              std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count(),
              ctx.shouldStop() ? " [stopped]" : "");
    return res;
}

} // namespace testsmem4u
