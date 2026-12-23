#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace testsmem4u {

// Errors the hardware detects and usually corrects itself never reach a data
// comparison: ECC memory fixes single-bit errors, and links between CPU, fabric
// and memory controller retry failed transfers. An unstable memory or fabric
// clock can therefore pass every pattern test while the operating system logs a
// stream of corrected errors. The monitor counts the ones reported during a run:
// WHEA events (System log) on Windows, EDAC memory-controller counters on Linux.
enum class HardwareErrorClass : uint8_t {
    MEMORY,       // memory controller or DRAM (ECC)
    INTERCONNECT, // bus/fabric transfers between CPU and memory or I/O
    OTHER         // caches, core internals, PCI Express, unidentified
};

struct HardwareErrorCounts {
    uint64_t memory = 0;
    uint64_t interconnect = 0;
    uint64_t other = 0;

    // Errors on the path a RAM test exercises; these fail a run.
    uint64_t relevant() const noexcept { return memory + interconnect; }
};

// Class of an x86 machine check from its MCi_STATUS error code (bits 15:0,
// compound codes of the Intel SDM Vol. 3B, "Interpreting the MCA Error Codes",
// which AMD uses for bus and cache errors as well). AMD memory controllers report
// DRAM ECC errors with a cache-hierarchy code (0x011B), which L3 errors can carry
// too, so that code stays OTHER; describeWheaEvent points it out.
HardwareErrorClass classifyMachineCheck(uint64_t mci_status) noexcept;

struct WheaEvent {
    uint32_t id = 0;
    std::optional<uint64_t> mci_status;
    std::string detail; // compact "key=value" list of the useful event fields
};

// Extracts the fields above from a rendered WHEA-Logger event. False without an
// event ID.
bool parseWheaEvent(std::string_view xml, WheaEvent& event);
HardwareErrorClass classifyWheaEvent(const WheaEvent& event) noexcept;
// Log text: event ID, fields and a note if the machine-check code is ambiguous.
std::string describeWheaEvent(const WheaEvent& event);

struct EdacControllerCounts {
    bool has_corrected = false;
    bool has_uncorrected = false;
    uint64_t corrected = 0;
    uint64_t uncorrected = 0;
};

struct EdacCounts {
    size_t controllers = 0;
    uint64_t corrected = 0;
    uint64_t uncorrected = 0;
    std::map<std::string, EdacControllerCounts> per_controller;
};

struct EdacDelta {
    uint64_t corrected = 0;
    uint64_t uncorrected = 0;
    uint64_t total_corrected = 0;
    uint64_t total_uncorrected = 0;
    std::vector<std::string> missing_controllers;
    std::vector<std::string> recovered_controllers;
    std::vector<std::string> reset_controllers;
};

// Tracks per-controller EDAC baselines across polls so a single controller reset
// or transient unreadable sysfs entry cannot turn another controller's historical
// counts into false-positive memory errors.
class EdacTracker {
public:
    explicit EdacTracker(const EdacCounts& initial);
    EdacDelta update(const EdacCounts& current);
    size_t controllers() const noexcept { return baselines_.size(); }

private:
    std::map<std::string, EdacControllerCounts> baselines_;
    std::map<std::string, bool> missing_;
};

// Reads ce_count/ue_count of every mc<N> directory below root.
EdacCounts readEdacCounts(const std::string& root);

// Not thread-safe: the progress thread polls during a run, the main thread polls
// once more after joining it.
class HardwareErrorMonitor {
public:
    HardwareErrorMonitor();
    ~HardwareErrorMonitor();
    HardwareErrorMonitor(const HardwareErrorMonitor&) = delete;
    HardwareErrorMonitor& operator=(const HardwareErrorMonitor&) = delete;

    // Begins observing; errors reported earlier are not counted. Returns false and
    // logs why when this system offers no source.
    bool start();
    // Collects and logs new errors. final_poll ignores the poll interval.
    void poll(bool final_poll = false);
    // Counts and logs `count` errors (called by poll; tests inject errors here).
    void record(HardwareErrorClass kind, uint64_t count, const std::string& detail);
    // Marks an active subscription as failed mid-run; already-recorded counts stay.
    void markDegraded() noexcept { degraded_ = true; }

    bool active() const noexcept { return source_ != nullptr && !degraded_; }
    bool degraded() const noexcept { return degraded_; }
    uint32_t lastError() const noexcept { return last_error_; }
    const HardwareErrorCounts& counts() const noexcept { return counts_; }
    std::string summary() const;

#if defined(_WIN32) && defined(TESTSMEM4U_TESTING)
    // The production subscription on a channel tests can write records to.
    bool startOnChannel(const wchar_t* channel, const wchar_t* query) { return subscribe(channel, query); }
    // Blocks until Windows signals new records; false on timeout.
    bool waitForRecords(uint32_t timeout_ms);
#endif

private:
#ifdef _WIN32
    bool subscribe(const wchar_t* channel, const wchar_t* query);
#endif
    struct Source;
    std::unique_ptr<Source> source_;
    HardwareErrorCounts counts_;
    uint64_t relevant_lines_ = 0;
    uint64_t other_lines_ = 0;
    uint32_t last_error_ = 0;
    bool degraded_ = false;
};

} // namespace testsmem4u
