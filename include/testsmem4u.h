// testsmem4u - Memory Testing Utility
// Master header including Types and Platform abstractions

#pragma once

#include "Types.h"
#include "Platform.h"
#include "Logger.h"

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <map>

namespace testsmem4u {

// Preset file structure
struct PresetInfo {
    std::string config_name;
    std::string config_author;
    uint32_t cores = 0;
    uint32_t tests = 0;
    uint32_t time_percent = 0;
    uint32_t cycles = 0;
    uint32_t memory_window_mb = 0;
    std::string test_sequence;
    std::map<uint32_t, TestConfig> test_configs;
    // "Sequence Start=staggered": chunk c starts the sequence at enabled slot
    // c * N / chunks, so workers run different tests at the same time.
    bool staggered_start = false;

    // TestMem5 extended fields
    uint32_t channels = 2;
    uint32_t interleave_type = 1;
    uint32_t reserved_memory_mb = 256;
    uint32_t lock_memory_granularity_mb = 16;
    uint32_t single_dimm_width_bits = 64;
    uint32_t operation_block_bytes = 64;
    uint32_t debug_level = 1;
    int32_t language = -1;
    bool valid = true;
    std::string validation_error;
};

// Where each memory chunk starts the test sequence. PRESET follows the
// preset's "Sequence Start" key; the others are --sequence-start overrides.
enum class SequenceStart : uint8_t { PRESET, ALIGNED, STAGGERED };

// Main configuration
struct Config {
    uint32_t memory_window_mb = 0;
    uint32_t memory_window_percent = 85;
    uint32_t cycles = 0;
    // Wall-clock test time limit in seconds (0 = none). Counted from the start
    // of testing (after allocation); the run stops when it expires, or after
    // `cycles` complete cycles if that comes first (cycles == 0: time only).
    uint64_t time_limit_seconds = 0;
    uint32_t cores = 0;
    bool halt_on_error = false;
    bool use_locked_memory = true;
    bool use_large_pages = true;  // Linux hugepages / Windows large pages
    bool debug_mode = false;
    std::string preset_file;
    PresetInfo preset;
    SequenceStart sequence_start = SequenceStart::PRESET; // runtime override only, not saved
};

inline bool staggeredSequenceStart(const Config& config) {
    return config.sequence_start == SequenceStart::STAGGERED ||
           (config.sequence_start == SequenceStart::PRESET && config.preset.staggered_start);
}

// Overall test run result
struct RunResult {
    uint64_t hard_errors = 0;
    uint64_t soft_errors = 0;
    uint64_t unverified_errors = 0;  // Counted mismatches without re-read classification (bounded sampling or destructive march).
    // Errors the hardware itself reported during the run (HardwareErrorMonitor):
    // memory and interconnect errors fail the run, others are informational.
    uint64_t hardware_memory_errors = 0;
    uint64_t hardware_interconnect_errors = 0;
    uint64_t hardware_other_errors = 0;
    bool hardware_errors_monitored = false;
    bool hardware_errors_degraded = false;
    uint64_t bytes_tested = 0;
    uint64_t cycles_completed = 0;
    double duration_seconds = 0.0;
    // Why testing ended, first match wins: "infrastructure failure", "cycles",
    // "time limit", "halt on error", "stop request" (Ctrl+C, console close).
    std::string stop_reason;
    bool infrastructure_failure = false;
    std::string infrastructure_error;
    
    uint64_t total_errors() const { return hard_errors + soft_errors + unverified_errors; }
    uint64_t verified_errors() const { return hard_errors + soft_errors; }
    uint64_t hardware_errors() const { return hardware_memory_errors + hardware_interconnect_errors; }
    bool errorsDetected() const { return total_errors() > 0 || hardware_errors() > 0; }
};

// Parse test sequence helper
std::vector<uint32_t> parseTestSequence(const std::string& sequence);
bool isKnownTestFunctionName(const std::string& name);

// Preset file operations
PresetInfo loadPreset(const std::string& filepath);
std::vector<std::string> listPresets(const std::string& directory);

// UI / Wizard
Config runConfigWizard();

} // namespace testsmem4u
