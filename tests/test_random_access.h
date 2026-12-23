#pragma once

void testLineLinearKernels() {
    alignas(64) std::array<uint64_t, 24> memory{};
    constexpr uint64_t sentinel = 0xA53C96E17BD0428FULL;
    constexpr uint64_t first = 0xFFFFFFFFFFFFFFF0ULL; // wraps within the line
    constexpr uint64_t step = 0x9E3779B97F4A7C15ULL;
    for (size_t words = 0; words <= simd::kLineWords; ++words) {
        memory.fill(sentinel);
        uint64_t* line = memory.data() + 8;
        simd::store_line_linear(line, words, first, step);
        bool stored = true;
        for (size_t i = 0; i < memory.size(); ++i) {
            const bool inside = i >= 8 && i - 8 < words;
            stored &= memory[i] == (inside ? first + (i - 8) * step : sentinel);
        }
        std::array<uint64_t, simd::kLineWords> observed{};
        expect(stored && simd::verify_line_linear(line, words, first, step, observed.data()) == 0,
               "Line kernel stores exactly the selected words and accepts them");
        for (size_t bad = 0; bad < words; ++bad) {
            line[bad] ^= uint64_t{1} << (bad * 8);
            line[words - 1] ^= uint64_t{1} << 63;
            const unsigned expected = (1U << bad) | (1U << (words - 1));
            expect(simd::verify_line_linear(line, words, first, step, observed.data()) == expected &&
                       observed[bad] == line[bad] && observed[words - 1] == line[words - 1],
                   "Line kernel reports every mismatching word with its observed value");
            line[bad] ^= uint64_t{1} << (bad * 8);
            line[words - 1] ^= uint64_t{1} << 63;
        }
    }
}

void testRandomAccessContracts() {
    alignas(64) std::array<uint64_t, 1088> memory{};
    constexpr uint64_t sentinel = 0xA53C96E17BD0428FULL;
    // Exercise carries across 32-bit word indices without allocating tens of GiB.
    // The offset is synthetic; it is never a physical or process address.
    const std::array<size_t, 3> offsets{
        0, size_t{0x10000}, std::numeric_limits<size_t>::max() > UINT32_MAX
            ? static_cast<size_t>(uint64_t{0x100000000} * 8 - 64) : size_t{0x80000000}};
    for (size_t offset : offsets) {
        for (size_t count : {0U, 1U, 2U, 7U, 15U, 16U, 17U, 31U, 32U, 33U, 511U, 513U, 1027U}) {
            for (uint32_t parameter : {0U, 1U, 3U, kRandomAccessPassLimit, kRandomAccessPassLimit + 1,
                                       kRandomAccessPassLimit + 13}) {
                memory.fill(sentinel);
                MemoryRegion region{};
                // Keep NT-store alignment while guarding both ends of the region.
                region.base = reinterpret_cast<uint8_t*>(memory.data() + 8);
                region.size = count * sizeof(uint64_t);
                region.base_offset_bytes = offset;
                TestContext ctx;
                TestConfig tc;
                tc.parameter = parameter;
                const auto result = TestEngine::runRandomAccess(ctx, region, tc, false);
                const uint64_t accesses = randomAccessIterations(parameter, count);
                expect(result.total_errors() == 0 && !ctx.shouldStop(),
                       "RandomAccess clean phases never invent errors at offset/size/parameter boundaries");
                // Each access reads one whole 64-byte line three times; only a region's
                // partial last line is shorter, and which accesses hit it is random.
                const size_t tail = count % simd::kLineWords;
                const size_t largest = std::min(count, simd::kLineWords);
                const size_t smallest = tail ? tail : largest;
                const uint64_t sweeps = 2 * uint64_t{region.size};
                expect(result.bytes_tested >= sweeps + 3 * accesses * smallest * sizeof(uint64_t) &&
                           result.bytes_tested <= sweeps + 3 * accesses * largest * sizeof(uint64_t),
                       "RandomAccess checks exactly two sweeps and three reads per selected line");
                bool restored = true;
                for (size_t i = 0; i < memory.size(); ++i) {
                    const uint64_t expected =
                        i >= 8 && i - 8 < count ? randomAccessValue(uint64_t{offset / 8} + i - 8, 0) : sentinel;
                    restored &= memory[i] == expected;
                }
                expect(restored, "RandomAccess restores every word and preserves boundary sentinels");
            }
        }
    }

    // With lanes + 1 lines, every band but the last contains one line, so lane k
    // reads line k and each phase of a batch makes kRandomAccessLanes
    // observations. Lane 0's post-load hook can therefore corrupt lane 1 before
    // its load, at any phase. Repairing in lane 1's post-load hook models a
    // transient observation exactly, without races, sleeps, or a second
    // implementation of the random generator.
    constexpr size_t lanes = kRandomAccessLanes;
    constexpr size_t words = (lanes + 1) * simd::kLineWords;
    // An explicit access count spanning more than two batches lets restored-phase
    // damage be observed again by the next batch.
    constexpr uint32_t accesses = kRandomAccessPassLimit + 1;
    static_assert(lanes >= 2 && words <= memory.size() - 8 && accesses > 2 * lanes,
                  "Fault injection needs two single-line lanes and a following batch");
    // Any word of lane 1's line: when only the selected word was compared, damage
    // in the other seven words of a fetched line stayed unseen at this point.
    for (size_t injection = 0; injection < 3 * simd::kLineWords; ++injection) {
        const size_t phase = injection / simd::kLineWords;
        const size_t victim = simd::kLineWords + injection % simd::kLineWords;
        for (bool transient : {false, true}) {
            for (bool halt : {false, true}) {
                MemoryRegion region{};
                region.base = reinterpret_cast<uint8_t*>(memory.data());
                region.size = words * sizeof(uint64_t);
                region.base_offset_bytes = 0x10000;
                size_t observations = 0;
                bool injected = false;
                bool repaired = false;
                TestContext ctx;
                ctx.phase_hook = [&](const char* name, const MemoryRegion&) {
                    if (std::string(name) != "Random observed") return;
                    const size_t observation = observations++;
                    if (observation == phase * lanes) {
                        memory[victim] ^= 0x74;
                        injected = true;
                    } else if (transient && observation == phase * lanes + 1) {
                        memory[victim] ^= 0x74;
                        repaired = true;
                    }
                };
                TestConfig tc;
                tc.parameter = accesses;
                const auto result = TestEngine::runRandomAccess(ctx, region, tc, halt);
                // Persistent restored-phase damage is also seen at the next
                // original read, then repaired by the next inversion/restore.
                const uint64_t expected_errors = !transient && !halt && phase == 2 ? 2 : 1;
                expect(injected && repaired == transient && result.total_errors() == expected_errors &&
                       result.soft_errors == (transient ? 1U : 0U) &&
                       result.hard_errors == (transient ? 0U : expected_errors) &&
                       result.unverified_errors == 0 && ctx.shouldStop() == halt,
                       "RandomAccess classifies first observations in original/inverted/restored phases exactly");
                if (!halt) {
                    bool restored = true;
                    for (size_t i = 0; i < words; ++i) {
                        restored &= memory[i] == randomAccessValue(region.base_offset_bytes / 8 + i, 0);
                    }
                    expect(restored, "RandomAccess continues and restores the region after a reported error");
                }
            }
        }
    }
}
