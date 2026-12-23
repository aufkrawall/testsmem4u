#include "TestEngineInternal.h"
#include "MemoryTestKernels.h"
#include <array>
#include <chrono>
#include <cstring>
#include <thread>

namespace testsmem4u {
namespace {

MemoryRegion slice(const MemoryRegion& region, size_t offset, size_t bytes) {
    MemoryRegion result = region;
    result.base += offset;
    result.base_offset_bytes += offset;
    result.size = bytes;
    return result;
}

uint64_t randomWord(uint64_t& state) {
    uint64_t value = (state += 0x9E3779B97F4A7C15ULL);
    value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ULL;
    value = (value ^ (value >> 27)) * 0x94D049BB133111EBULL;
    return value ^ (value >> 31);
}

} // namespace

TestResult TestEngine::runRefreshStable(TestContext& ctx, const MemoryRegion& region,
                                       const TestConfig& config, bool stop) {
    TestResult res;
    VerificationProgress progress(ctx, res, region);
    const size_t split = (region.size / 2 / 64) * 64;
    const uint32_t delay_ms = config.parameter ? config.parameter : 100;
    auto now = [&]() {
#ifdef TESTSMEM4U_TESTING
        if (ctx.retention_clock) return ctx.retention_clock();
#endif
        return std::chrono::steady_clock::now();
    };
    // Keep each held half untouched while the other half performs real
    // write/verify tests. Rotate roles so every word receives both polarities.
    const unsigned sides = split ? 2U : 1U;
    RepetitionProgress steps(ctx, uint64_t{sides} * 2);
    for (unsigned side = 0; side < sides && !ctx.shouldStop(); ++side) {
        const MemoryRegion held = split ? (side == 0 ? slice(region, 0, split) :
                                           slice(region, split, region.size - split)) : region;
        const MemoryRegion active = split ? (side == 0 ? slice(region, split, region.size - split) :
                                             slice(region, 0, split)) : slice(region, 0, 0);
        auto* ptr = reinterpret_cast<uint64_t*>(held.base);
        const size_t count = held.size / sizeof(uint64_t);
        TestConfig background;
        background.pattern_mode = 1;
        background.pattern_param1 = 0x9E3779B97F4A7C15ULL;
        // pattern already carries this pass's variation mask. Varying the
        // background again XORs the same mask twice (runSimpleTest applies
        // variationMask(variation, 0)), which cancelled it: the active half
        // then rewrote identical data every pass and lost its complement
        // relationship with the held half.
        background.variation = 0;
        // The background cursor persists across dwell windows so short dwells
        // still sweep the whole active half instead of re-testing its start.
        size_t active_cursor = 0;
        bool background_inverted = false;
        // Both polarities still give every cell both states; the value changes per pass.
        const uint64_t held_base = config.pattern_param0 ^ variationMask(config.variation, 0);
        for (unsigned polarity = 0; polarity < 2 && !ctx.shouldStop(); ++polarity) {
            const uint64_t pattern = polarity ? ~held_base : held_base;
            steps.begin(uint64_t{side} * 2 + polarity);
            simd::generate_pattern_uniform(ptr, count, pattern, true);
            simd::flush_after_streaming_fill(ptr, held.size);
            const auto hold_start = now();
            const auto deadline = hold_start + std::chrono::milliseconds(delay_ms);
            testPhase(ctx, "Retention held", held);
            size_t active_chunks = 0;
            size_t active_wraps = 0;
            while (!ctx.shouldStop() && now() < deadline) {
                if (active.size) {
                    // Bound cancellation and deadline overshoot without shrinking
                    // the retention region or adding compute-only work.
                    constexpr size_t chunk_bytes = size_t{2} * 1024 * 1024;
                    const auto chunk = slice(active, active_cursor,
                                             std::min(chunk_bytes, active.size - active_cursor));
                    background.pattern_param0 = background_inverted ? pattern : ~pattern;
                    testPhase(ctx, "Retention active", chunk);
                    progress.mergeNested(runSimpleTest(ctx, chunk, background, stop));
                    ++active_chunks;
                    active_cursor += chunk.size;
                    if (active_cursor >= active.size) {
                        active_cursor = 0;
                        background_inverted = !background_inverted;
                        ++active_wraps;
                    }
                } else {
                    // Sub-cache-line inputs cannot provide a disjoint active
                    // region. Only this tiny-input fallback deliberately idles.
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            if (ctx.shouldStop()) break;
            const double held_seconds = std::chrono::duration<double>(now() - hold_start).count();
            testPhase(ctx, "Retention verify", held);
            simd::flush_cache_region(ptr, held.size);
            const uint64_t errors_before = res.total_errors();
            constexpr size_t block = size_t{256} * 1024;
            for (size_t i = 0; i < count && !ctx.shouldStop(); i += block) {
                const size_t n = std::min(block, count - i);
                verifyAndReport(held, ptr + i, n, i, 0, pattern, 0, res, ctx, "RefreshStable", stop);
                progress.addBytes(n * sizeof(uint64_t));
            }
            LOG_DEBUG("RefreshStable: held offset=%zu bytes=%zu pattern=0x%016llx active-base=0x%016llx "
                      "dwell=%.3fs (min %ums) active chunks=%zu full sweeps=%zu cursor=%zu errors=%llu",
                      held.base_offset_bytes, held.size, static_cast<unsigned long long>(pattern),
                      static_cast<unsigned long long>(background.pattern_param0 ^
                                                      variationMask(background.variation, 0)),
                      held_seconds, delay_ms, active_chunks, active_wraps, active_cursor,
                      static_cast<unsigned long long>(res.total_errors() - errors_before));
        }
    }
    return res;
}

TestResult TestEngine::runRandomAccess(TestContext& ctx, const MemoryRegion& region,
                                      const TestConfig& config, bool stop) {
    TestResult res;
    VerificationProgress progress(ctx, res, region);
    auto* ptr = reinterpret_cast<uint64_t*>(region.base);
    const size_t count = region.size / sizeof(uint64_t);
    const uint64_t word_start = globalWordStart(region);
    if (!count || ctx.shouldStop()) return res;
    // New values and a new access order on every pass; pass 0 keeps the old order.
    const uint64_t salt = variationMask(config.variation, 0);
    auto valueAt = [&](size_t idx) { return randomAccessValue(word_start + idx, salt); };
    simd::generate_pattern_linear(ptr, count, salt, kRandomAccessStep, true, word_start);
    simd::flush_after_streaming_fill(ptr, region.size);
    testPhase(ctx, "Random filled", region);
    auto verifyAll = [&]() {
        constexpr size_t block = size_t{256} * 1024;
        for (size_t i = 0; i < count && !ctx.shouldStop(); i += block) {
            const size_t n = std::min(block, count - i);
            verifyAndReport(region, ptr + i, n, i, 2, salt, kRandomAccessStep, res, ctx, "RandomAccess (Sweep)", stop);
            progress.addBytes(n * sizeof(uint64_t));
        }
    };
    verifyAll();
    // The sweep leaves its most recent lines cached; random reads must see DRAM.
    simd::flush_cache_region(ptr, region.size);
    const auto started = std::chrono::steady_clock::now();
    const uint64_t iterations = randomAccessIterations(config.parameter, count);
    uint64_t state = 0x1234567890ABCDEFULL ^ word_start ^ salt;
    // Every access checks and rewrites one whole 64-byte line, the unit DRAM
    // transfers. Until 2026-12-23 only the selected 8-byte word was compared, so
    // seven eighths of every fetched burst went unchecked and unchanged. Regions
    // start on a line boundary (page-aligned chunks, MiB-sized blocks).
    constexpr size_t line_words = simd::kLineWords;
    const size_t lines = (count + line_words - 1) / line_words;
    constexpr size_t lanes = kRandomAccessLanes;
    std::array<size_t, lanes> indices{}; // first word of each selected line
    std::array<size_t, lanes> band_starts{};
    std::array<size_t, lanes> band_sizes{};
    std::array<void*, lanes> flush_lines{};
    std::array<uint64_t, line_words> observed{};
    std::vector<std::pair<uint64_t, uint64_t>> errors;
    errors.reserve(lanes * line_words);
    uint64_t mismatch_batches = 0;
    const size_t width = std::min(lanes, lines);
    const size_t band_lines = lines / width;
    for (size_t lane = 0; lane < width; ++lane) {
        band_starts[lane] = band_lines * lane;
        const size_t span = lane + 1 == width ? lines - band_starts[lane] : band_lines;
        band_sizes[lane] = span;
    }
    auto lineWords = [&](size_t idx) { return std::min(line_words, count - idx); };
    // The complement of linear data is linear too: ~(v + k * s) == ~v - k * s.
    constexpr uint64_t inverted_step = 0 - kRandomAccessStep;
    testPhase(ctx, "Random checks", region);
    RepetitionProgress steps(ctx, iterations);
    for (uint64_t done = 0; done < iterations && !ctx.shouldStop();) {
        // One relaxed store per 64Ki accesses keeps status updates off the hot path.
        if ((done & 0xFFFF) < width) steps.begin(done);
        const size_t n = static_cast<size_t>(std::min<uint64_t>(width, iterations - done));
        size_t batch_words = 0;
        // Disjoint address bands guarantee no duplicate outstanding writes.
        // Independent loads and batched flushes expose memory-level parallelism.
        for (size_t lane = 0; lane < n; ++lane) {
            indices[lane] = (band_starts[lane] + randomWord(state) % band_sizes[lane]) * line_words;
            flush_lines[lane] = ptr + indices[lane];
            batch_words += lineWords(indices[lane]);
        }
        for (unsigned phase = 0; phase < 3 && !ctx.shouldStop(); ++phase) {
            errors.clear();
            // Start all misses before comparing: the comparisons of 16 whole lines
            // do not fit the out-of-order window, which would serialize the reads.
            for (size_t lane = 0; lane < n; ++lane) __builtin_prefetch(ptr + indices[lane]);
            for (size_t lane = 0; lane < n; ++lane) {
                const size_t idx = indices[lane];
                const size_t words = lineWords(idx);
                const uint64_t first = valueAt(idx);
                const unsigned mismatches =
                    phase == 1 ? simd::verify_line_linear(ptr + idx, words, ~first, inverted_step, observed.data())
                               : simd::verify_line_linear(ptr + idx, words, first, kRandomAccessStep, observed.data());
#ifdef TESTSMEM4U_TESTING
                if (ctx.phase_hook) ctx.phase_hook("Random observed", region);
#endif
                for (size_t k = 0; mismatches >> k; ++k) {
                    if ((mismatches >> k) & 1U) errors.emplace_back(idx + k, observed[k]);
                }
            }
            if (!errors.empty() && ++mismatch_batches <= kRandomAccessMismatchLogLimit) {
                LOG_DEBUG("RandomAccess mismatch: offset=%zu batch-start=%llu phase=%s lanes=%zu words=%zu%s",
                          region.base_offset_bytes, static_cast<unsigned long long>(done),
                          phase == 0 ? "original" : phase == 1 ? "inverted" : "restored", n, errors.size(),
                          mismatch_batches == kRandomAccessMismatchLogLimit
                              ? " (limit reached; further batches only counted)" : "");
            }
            classifyAndLogErrors(region, ptr, errors, errors.size(), 0,
                                 [&](size_t idx) { return phase == 1 ? ~valueAt(idx) : valueAt(idx); },
                                 res, ctx, "RandomAccess", stop);
            progress.addBytes(batch_words * sizeof(uint64_t));
            if (phase == 2 || ctx.shouldStop()) break;
            for (size_t lane = 0; lane < n; ++lane) {
                const size_t idx = indices[lane];
                const uint64_t first = valueAt(idx);
                if (phase == 0) simd::store_line_linear(ptr + idx, lineWords(idx), ~first, inverted_step);
                else simd::store_line_linear(ptr + idx, lineWords(idx), first, kRandomAccessStep);
            }
            simd::flush_cache_lines(flush_lines.data(), n, line_words * sizeof(uint64_t));
        }
        done += n;
    }
    LOG_DEBUG("RandomAccess: offset=%zu words=%zu line-accesses=%llu (Parameter=%u) lanes=%zu line-words=%zu "
              "salt=0x%016llx flush=batch errors=%llu mismatch-batches=%llu in %.3fs%s",
              region.base_offset_bytes, count, static_cast<unsigned long long>(iterations), config.parameter,
              width, line_words, static_cast<unsigned long long>(salt),
              static_cast<unsigned long long>(res.total_errors()),
              static_cast<unsigned long long>(mismatch_batches),
              std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count(),
              ctx.shouldStop() ? " [stopped]" : "");
    // Catch damage to non-selected cells and the last restored values too.
    simd::flush_cache_region(ptr, region.size);
    testPhase(ctx, "Random final", region);
    verifyAll();
    if (!ctx.shouldStop()) {
        res.residual = {ResidualPattern::Kind::LINEAR, salt, kRandomAccessStep, 0, 0, region.base_offset_bytes,
                        region.size};
    }
    return res;
}

TestResult TestEngine::runBlockMove(TestContext& ctx, const MemoryRegion& region,
                                   const TestConfig& config, bool stop) {
    TestResult res;
    auto* ptr = reinterpret_cast<uint64_t*>(region.base);
    const size_t count = region.size / sizeof(uint64_t);
    if (count < 2) return runSimpleTest(ctx, region, config, stop);
    VerificationProgress progress(ctx, res, region);
    const size_t half = count / 2;
    const uint64_t start = globalWordStart(region);
    const uint64_t step = 0x9E3779B97F4A7C15ULL;
    const uint32_t repeats = config.parameter ? config.parameter : 1;
    constexpr size_t block = size_t{256} * 1024;
    std::vector<std::pair<uint64_t, uint64_t>> errors;
    errors.reserve(128);
    RepetitionProgress steps(ctx, repeats);
    for (uint32_t r = 0; r < repeats && !ctx.shouldStop(); ++r) {
        steps.begin(r);
        const uint64_t pattern = config.pattern_param0 ^ (step * r) ^ variationMask(config.variation, 0);
        simd::generate_pattern_linear(ptr, count, pattern, step, true, start);
        simd::flush_after_streaming_fill(ptr, region.size);
        for (unsigned direction = 0; direction < 2 && !ctx.shouldStop(); ++direction) {
            auto* source = direction ? ptr + half : ptr;
            auto* destination = direction ? ptr : ptr + half;
            const uint64_t errors_before = res.total_errors();
            if (direction) {
                // Poison the destination so a failed/no-op copy cannot pass.
                simd::generate_pattern_linear(destination, half, ~pattern, step, true, start);
            }
            std::memcpy(destination, source, half * sizeof(uint64_t));
            simd::flush_cache_region(ptr, region.size);
            testPhase(ctx, "Block moved", region);
            for (size_t side = 0; side < 2 && !ctx.shouldStop(); ++side) {
                // Both copies contain the first half's address-dependent data.
                // Error addresses must still identify the actual copy.
                const auto copy = slice(region, side * half * 8, half * 8);
                for (size_t i = 0; i < half && !ctx.shouldStop(); i += block) {
                    const size_t n = std::min(block, half - i);
                    errors.clear();
                    const size_t found = simd::verify_pattern_linear(ptr + side * half + i, n,
                                                                     start + i, pattern, step, errors);
                    classifyAndLogErrors(copy, reinterpret_cast<uint64_t*>(copy.base), errors, found, i,
                                         [&](size_t k) { return pattern + (start + k) * step; },
                                         res, ctx, "BlockMove", stop);
                    progress.addBytes(n * sizeof(uint64_t));
                }
            }
            LOG_DEBUG("BlockMove: offset=%zu words=%zu repeat=%u direction=%s errors=%llu%s",
                      region.base_offset_bytes, count, r, direction ? "upper->lower" : "lower->upper",
                      static_cast<unsigned long long>(res.total_errors() - errors_before),
                      ctx.shouldStop() ? " [stopped]" : "");
        }
        if ((count & 1) && !ctx.shouldStop()) {
            verifyAndReport(region, ptr + count - 1, 1, count - 1, 2, pattern, step,
                            res, ctx, "BlockMove (Tail)", stop);
            progress.addBytes(sizeof(uint64_t));
        }
    }
    return res;
}

} // namespace testsmem4u
