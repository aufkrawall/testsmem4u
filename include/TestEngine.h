#pragma once

#include "Platform.h"
#include "simd_ops.h"
#include "testsmem4u.h"
#include "Types.h"
#include "TestProgress.h"
#include <vector>
#include <map>
#include <atomic>
#include <chrono>
#include <mutex>
#include <cstdio>
#include <string_view>
#ifdef TESTSMEM4U_TESTING
#include <functional>
#endif

namespace testsmem4u {

class HardwareErrorMonitor;

struct TestContext {
    std::atomic<bool> stop_flag{false};
    const std::atomic<bool>* external_stop = nullptr;
#ifdef TESTSMEM4U_TESTING
    std::function<void(const char*, const MemoryRegion&)> phase_hook;
    std::function<std::chrono::steady_clock::time_point()> retention_clock;
    std::function<void()> monitor_hook;
    // Runs after every hardware-error poll; tests record() errors through it.
    std::function<void(HardwareErrorMonitor&)> hardware_error_hook;
    std::function<void()> failure_message_hook;
#endif
    std::atomic<uint64_t> total_hard_errors{0};
    std::atomic<uint64_t> total_soft_errors{0};
    std::atomic<uint64_t> total_unverified_errors{0};
    std::atomic<uint64_t> total_bytes{0};
    // Fixed before threads start and folded into the totals only after joining.
    std::vector<ProgressCounters> worker_progress;
    // Cross-worker disturbance tracking: workers run independently, so one
    // region's RowHammer can overlap (and physically disturb rows shared with)
    // a neighbouring region's unrelated test. Used only to annotate errors.
    std::atomic<uint32_t> disturbance_active{0};
    std::atomic<uint64_t> disturbance_starts{0};
    std::atomic<bool> infrastructure_failure{false};

    std::mutex failure_mutex;
    std::string infrastructure_error;
    std::atomic<const char*> infrastructure_fallback{"RAM-test infrastructure failure (diagnostics unavailable)."};

    void publishProgress(const TestResult& delta) noexcept {
        if (ProgressBinding::publish(this, delta)) return;
        // Standalone kernel calls have no worker binding.
        if (delta.bytes_tested) total_bytes.fetch_add(delta.bytes_tested, std::memory_order_relaxed);
        if (delta.hard_errors) total_hard_errors.fetch_add(delta.hard_errors, std::memory_order_relaxed);
        if (delta.soft_errors) total_soft_errors.fetch_add(delta.soft_errors, std::memory_order_relaxed);
        if (delta.unverified_errors) total_unverified_errors.fetch_add(delta.unverified_errors, std::memory_order_relaxed);
    }

    TestResult progressSnapshot() const noexcept {
        TestResult result;
        result.bytes_tested = total_bytes.load(std::memory_order_relaxed);
        result.hard_errors = total_hard_errors.load(std::memory_order_relaxed);
        result.soft_errors = total_soft_errors.load(std::memory_order_relaxed);
        result.unverified_errors = total_unverified_errors.load(std::memory_order_relaxed);
        for (const auto& worker : worker_progress) result.merge(worker.snapshot());
        return result;
    }

    void finishProgress() noexcept {
        const auto totals = progressSnapshot();
        total_bytes.store(totals.bytes_tested, std::memory_order_relaxed);
        total_hard_errors.store(totals.hard_errors, std::memory_order_relaxed);
        total_soft_errors.store(totals.soft_errors, std::memory_order_relaxed);
        total_unverified_errors.store(totals.unverified_errors, std::memory_order_relaxed);
        worker_progress.clear();
    }

    void requestStop() noexcept {
        stop_flag.store(true, std::memory_order_release);
    }

    bool shouldStop() {
        return stop_flag.load(std::memory_order_acquire) ||
               (external_stop && external_stop->load(std::memory_order_acquire));
    }

    // The first failure owns its message. Call before any allocating diagnostics;
    // fallback must be a static literal so it remains valid after threads join.
    bool beginInfrastructureFailure(const char* fallback) noexcept {
        requestStop();
        bool expected = false;
        if (!infrastructure_failure.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return false;
        infrastructure_fallback.store(fallback, std::memory_order_release);
        return true;
    }

    void storeInfrastructureFailureMessage(std::string_view message) {
#ifdef TESTSMEM4U_TESTING
        if (failure_message_hook) failure_message_hook();
#endif
        std::lock_guard<std::mutex> lock(failure_mutex);
        infrastructure_error.assign(message.data(), message.size());
    }

    void setInfrastructureFailure(std::string_view message) noexcept {
        if (!beginInfrastructureFailure("RAM-test infrastructure failure (diagnostics unavailable).")) return;
        try {
            storeInfrastructureFailureMessage(message);
        } catch (...) {
            std::fputs("RAM-test infrastructure failure: diagnostic details unavailable\n", stderr);
        }
    }

    bool hasInfrastructureFailure() const {
        return infrastructure_failure.load(std::memory_order_acquire);
    }

    std::string getInfrastructureFailureMessage() {
        std::lock_guard<std::mutex> lock(failure_mutex);
        if (infrastructure_error.empty() && hasInfrastructureFailure()) {
            return infrastructure_fallback.load(std::memory_order_acquire);
        }
        return infrastructure_error;
    }
};

class TestEngine {
public:
    static RunResult runTests(const Config& config
#ifdef TESTSMEM4U_TESTING
                             , std::function<MemoryGuard(size_t, bool, bool)> allocator = {}
#endif
                             );
    // Latches for the rest of the process: a request made before runTests
    // (startup countdown, wizard) makes it return without allocating.
    static void requestStop();
#ifdef TESTSMEM4U_TESTING
    static void clearStopRequestForTesting();
#endif

    static TestResult runSimpleTest(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runMirrorMove(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runMirrorMove128(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runRefreshStable(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    
    static TestResult runWalkingBit(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop, bool invert);
    static TestResult runWalkingOnes(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runWalkingZeros(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    
    static TestResult runLFSRPattern(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runRowHammerTest(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runMovingInversion(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runMovingInversionLFSR(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runMovingInversionWalking(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runBlockMove(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runModulo20(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);
    static TestResult runRandomAccess(TestContext& ctx, const MemoryRegion& region, const TestConfig& config, bool stop);

    static size_t verifyAndReport(const MemoryRegion& region, const uint64_t* ptr, size_t count, size_t start_idx,
                                   uint8_t pattern_mode, uint64_t param0, uint64_t param1,
                                   TestResult& res, TestContext& ctx, const std::string& test_name, bool halt_on_error,
                                   size_t max_error_samples = simd::MAX_ERROR_SAMPLES_PER_BLOCK);

#ifndef TESTSMEM4U_TESTING
private:
#endif
    static RunResult executeSuite(const Config& config, const MemoryRegion& region,
                                  const std::vector<uint32_t>& seq,
                                  const std::map<uint32_t, TestConfig>& configs
#ifdef TESTSMEM4U_TESTING
                                  , TestContext* instrumentation = nullptr
#endif
                                  );

    static TestResult runRegionWork(TestContext& ctx, const MemoryRegion& region, const TestConfig& test_config,
                                    bool halt_on_error);

    static TestResult runTest(TestContext& ctx, const std::string& name, const MemoryRegion& region,
                              const TestConfig& config, bool stop);
};

#ifdef TESTSMEM4U_TESTING
uint64_t test_lfsr_next(uint64_t val);
#endif

} // namespace testsmem4u
