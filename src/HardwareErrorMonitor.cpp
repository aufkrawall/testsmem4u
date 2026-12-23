#include "HardwareErrorMonitor.h"
#include "Logger.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winevt.h>
#endif

namespace testsmem4u {
namespace {

// Detailed lines per run and class; later errors are only counted.
constexpr uint64_t kMaxRelevantLines = 16;
constexpr uint64_t kMaxOtherLines = 4;

const char* className(HardwareErrorClass kind) {
    switch (kind) {
        case HardwareErrorClass::MEMORY: return "memory";
        case HardwareErrorClass::INTERCONNECT: return "interconnect";
        default: return "other";
    }
}

// Text of <Data Name='key'>text</Data>; empty if the field is absent.
std::string_view dataField(std::string_view xml, std::string_view key) {
    for (const char quote : {'\'', '"'}) {
        std::string name = "Name=";
        name.push_back(quote);
        name.append(key);
        name.push_back(quote);
        const size_t at = xml.find(name);
        if (at == std::string_view::npos) continue;
        const size_t begin = xml.find('>', at);
        // An empty element (<Data Name='key'/>) has no text.
        if (begin == std::string_view::npos || xml[begin - 1] == '/') return {};
        const size_t end = xml.find('<', begin);
        if (end == std::string_view::npos) return {};
        return xml.substr(begin + 1, end - begin - 1);
    }
    return {};
}

std::optional<uint64_t> parseNumber(std::string_view text) {
    int base = 10;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text.remove_prefix(2);
        base = 16;
    }
    uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (text.empty() || result.ec != std::errc{} || result.ptr != text.data() + text.size()) return std::nullopt;
    return value;
}

std::optional<uint64_t> parseDecimalFile(const std::filesystem::path& path) {
    std::ifstream in(path);
    if (!in) return std::nullopt;
    std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string_view text = raw;
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\r' || text.front() == '\n')) {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' || text.back() == '\n')) {
        text.remove_suffix(1);
    }
    uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, 10);
    if (text.empty() || result.ec != std::errc{} || result.ptr != text.data() + text.size()) return std::nullopt;
    return value;
}

bool applyEdacCounter(bool& prev_has, uint64_t& prev_val, bool curr_has, uint64_t curr_val, uint64_t& out_delta) {
    if (!curr_has) return false;
    if (!prev_has) {
        prev_has = true;
        prev_val = curr_val;
        return false;
    }
    if (curr_val >= prev_val) {
        out_delta += curr_val - prev_val;
        prev_val = curr_val;
        return false;
    }
    // Single-controller reset (e.g. sysfs reset_counters or driver reload):
    // count only post-reset errors on this controller and rebase.
    out_delta += curr_val;
    prev_val = curr_val;
    return true;
}

} // namespace

HardwareErrorClass classifyMachineCheck(uint64_t mci_status) noexcept {
    // Bit 12 is the correction-report filtering flag, not part of the code.
    const uint32_t code = static_cast<uint32_t>(mci_status & 0xFFFFU) & ~0x1000U;
    if ((code & 0xFF80U) == 0x0080U || (code & 0xFF80U) == 0x0280U) return HardwareErrorClass::MEMORY;
    if ((code & 0xF800U) == 0x0800U) return HardwareErrorClass::INTERCONNECT;
    return HardwareErrorClass::OTHER;
}

bool parseWheaEvent(std::string_view xml, WheaEvent& event) {
    event = {};
    constexpr std::string_view prefix = "<EventID";
    size_t tag = std::string_view::npos;
    for (size_t pos = 0; (pos = xml.find(prefix, pos)) != std::string_view::npos; pos += prefix.size()) {
        if (pos + prefix.size() >= xml.size()) break;
        const char next = xml[pos + prefix.size()];
        if (next == '>' || next == '/' || next == ' ' || next == '\t' || next == '\r' || next == '\n') {
            tag = pos;
            break;
        }
    }
    if (tag == std::string_view::npos) return false;
    const size_t begin = xml.find('>', tag);
    if (begin == std::string_view::npos || xml[begin - 1] == '/') return false;
    const size_t end = xml.find('<', begin);
    if (end == std::string_view::npos) return false;
    const auto id = parseNumber(xml.substr(begin + 1, end - begin - 1));
    if (!id || *id > UINT32_MAX) return false;
    event.id = static_cast<uint32_t>(*id);
    for (const char* key : {"MciStat", "MciStatus"}) {
        if (!event.mci_status) event.mci_status = parseNumber(dataField(xml, key));
    }
    constexpr size_t max_value = 40;
    for (const char* key : {"ErrorSource", "ErrorType", "ApicId", "MCABank", "Bank", "MciStat", "MciStatus", "MciAddr",
                            "PhysicalAddress", "Module", "Row", "Column"}) {
        const std::string_view value = dataField(xml, key).substr(0, max_value);
        if (value.empty()) continue;
        event.detail += event.detail.empty() ? "" : " ";
        event.detail.append(key).append("=").append(value);
    }
    return true;
}

// Event IDs of the Microsoft-Windows-WHEA-Logger manifest. Every ID exists in a
// fatal and a corrected variant; both mean the hardware reported an error.
HardwareErrorClass classifyWheaEvent(const WheaEvent& event) noexcept {
    switch (event.id) {
        case 22: case 23: case 46: case 47: case 48: case 49: // component memory
            return HardwareErrorClass::MEMORY;
        case 20: case 21: // AMD northbridge: memory controller and links
            return HardwareErrorClass::INTERCONNECT;
        case 18: case 19: // processor core: the machine-check code tells what failed
            return event.mci_status ? classifyMachineCheck(*event.mci_status) : HardwareErrorClass::OTHER;
        default: // PCI Express, PCI-X, ARM processor, raw records
            return HardwareErrorClass::OTHER;
    }
}

std::string describeWheaEvent(const WheaEvent& event) {
    std::string text = "WHEA event " + std::to_string(event.id);
    if (!event.detail.empty()) text += " " + event.detail;
    // Generic read at level L3/generic, without the filter flag (bit 12).
    constexpr uint64_t ambiguous_code = 0x011BU;
    if ((event.id == 18 || event.id == 19) && event.mci_status &&
        (*event.mci_status & 0xEFFFU) == ambiguous_code) {
        text += " (ambiguous code 0x011b: an L3 cache error, or a DRAM ECC error from an AMD memory controller)";
    }
    return text;
}

EdacCounts readEdacCounts(const std::string& root) {
    EdacCounts counts;
    std::error_code error;
    std::filesystem::directory_iterator entry(root, error);
    const std::filesystem::directory_iterator end;
    for (; !error && entry != end; entry.increment(error)) {
        const std::string name = entry->path().filename().string();
        if (name.size() < 3 || name.compare(0, 2, "mc") != 0 ||
            name.find_first_not_of("0123456789", 2) != std::string::npos) {
            continue;
        }
        EdacControllerCounts mc;
        if (const auto ce = parseDecimalFile(entry->path() / "ce_count")) {
            mc.has_corrected = true;
            mc.corrected = *ce;
            counts.corrected += *ce;
        }
        if (const auto ue = parseDecimalFile(entry->path() / "ue_count")) {
            mc.has_uncorrected = true;
            mc.uncorrected = *ue;
            counts.uncorrected += *ue;
        }
        if (mc.has_corrected || mc.has_uncorrected) {
            counts.per_controller.emplace(name, mc);
            ++counts.controllers;
        }
    }
    return counts;
}

EdacTracker::EdacTracker(const EdacCounts& initial) : baselines_(initial.per_controller) {}

EdacDelta EdacTracker::update(const EdacCounts& current) {
    EdacDelta delta;
    delta.total_corrected = current.corrected;
    delta.total_uncorrected = current.uncorrected;
    for (auto& [name, prev] : baselines_) {
        const auto it = current.per_controller.find(name);
        if (it == current.per_controller.end()) {
            if (!missing_[name]) {
                missing_[name] = true;
                delta.missing_controllers.push_back(name);
            }
            continue;
        }
        if (missing_[name]) {
            missing_[name] = false;
            delta.recovered_controllers.push_back(name);
        }
        const EdacControllerCounts& curr = it->second;
        const bool ce_reset =
            applyEdacCounter(prev.has_corrected, prev.corrected, curr.has_corrected, curr.corrected, delta.corrected);
        const bool ue_reset = applyEdacCounter(prev.has_uncorrected, prev.uncorrected, curr.has_uncorrected,
                                               curr.uncorrected, delta.uncorrected);
        if (ce_reset || ue_reset) delta.reset_controllers.push_back(name);
    }
    for (const auto& [name, curr] : current.per_controller) {
        if (baselines_.find(name) == baselines_.end()) {
            baselines_.emplace(name, curr);
        }
    }
    return delta;
}

#ifdef _WIN32

// Pull subscription to WHEA-Logger events. Windows signals an event object when
// new records arrive, so polling is a zero-timeout wait and never scans the log.
struct HardwareErrorMonitor::Source {
    HMODULE library = nullptr;
    HANDLE signal = nullptr;
    EVT_HANDLE subscription = nullptr;
    decltype(&EvtSubscribe) subscribe = nullptr;
    decltype(&EvtNext) next = nullptr;
    decltype(&EvtRender) render = nullptr;
    decltype(&EvtClose) close = nullptr;
    // Diagnostics: records seen only by the final poll mean the signal never came.
    uint64_t polls = 0;
    uint64_t signalled_polls = 0;
    uint64_t running_events = 0;
    uint64_t final_events = 0;

    Source() = default;
    Source(const Source&) = delete;
    Source& operator=(const Source&) = delete;
    ~Source() {
        if (subscription) close(subscription);
        if (signal) CloseHandle(signal);
        if (library) FreeLibrary(library);
    }

    template <typename Fn>
    bool load(Fn& target, const char* name) {
        const FARPROC raw = GetProcAddress(library, name);
        static_assert(sizeof(target) == sizeof(raw), "Unexpected function pointer size mismatch");
        void* address = reinterpret_cast<void*>(raw);
        target = reinterpret_cast<Fn>(address);
        return target != nullptr;
    }

    bool open(const wchar_t* channel, const wchar_t* query) {
        library = LoadLibraryExW(L"wevtapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library || !load(subscribe, "EvtSubscribe") || !load(next, "EvtNext") || !load(render, "EvtRender") ||
            !load(close, "EvtClose")) {
            return false;
        }
        // Initially set: Windows signals new records only after EvtNext has reported
        // an empty subscription once, so the first poll must call it unprompted.
        signal = CreateEventW(nullptr, TRUE, TRUE, nullptr);
        if (!signal) return false;
        subscription = subscribe(nullptr, signal, channel, query, nullptr, nullptr, nullptr,
                                 EvtSubscribeToFutureEvents);
        return subscription != nullptr;
    }

    std::string renderXml(EVT_HANDLE event) const {
        DWORD used = 0;
        DWORD properties = 0;
        std::vector<wchar_t> buffer;
        if (!render(nullptr, event, EvtRenderEventXml, 0, nullptr, &used, &properties) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            buffer.resize(used / sizeof(wchar_t) + 1);
            if (!render(nullptr, event, EvtRenderEventXml, static_cast<DWORD>(buffer.size() * sizeof(wchar_t)),
                        buffer.data(), &used, &properties)) {
                buffer.clear();
            }
        }
        // Every field used here is ASCII; anything else becomes a placeholder.
        std::string text;
        for (const wchar_t c : buffer) {
            if (c == L'\0') break;
            text.push_back(c >= 0x20 && c < 0x7F ? static_cast<char>(c) : '?');
        }
        return text;
    }

    void collect(HardwareErrorMonitor& monitor, bool final_poll) {
        const bool signalled = WaitForSingleObject(signal, 0) == WAIT_OBJECT_0;
        ++polls;
        if (signalled) ++signalled_polls;
        if (signalled || final_poll) {
            // Reset before draining: a record arriving meanwhile signals again.
            ResetEvent(signal);
            (final_poll ? final_events : running_events) += drain(monitor, final_poll);
        }
        if (final_poll) {
            LOG_DEBUG("Hardware errors: WHEA polls=%llu signalled=%llu events-while-running=%llu events-at-end=%llu%s",
                      static_cast<unsigned long long>(polls), static_cast<unsigned long long>(signalled_polls),
                      static_cast<unsigned long long>(running_events), static_cast<unsigned long long>(final_events),
                      monitor.degraded() ? " [degraded]" : "");
        }
    }

    // Records the queued events, up to the batch limit, and returns their number.
    uint64_t drain(HardwareErrorMonitor& monitor, bool final_poll) {
        // Bound non-final polls so a WHEA storm cannot starve halt-on-error or
        // status updates while workers keep running; final polls cap shutdown.
        const size_t max_batches = final_poll ? 256 : 4;
        std::array<EVT_HANDLE, 16> events{};
        uint64_t drained = 0;
        size_t batches = 0;
        while (batches < max_batches) {
            DWORD returned = 0; // EvtNext leaves it untouched on some failures
            if (!next(subscription, static_cast<DWORD>(events.size()), events.data(), 0, 0, &returned)) {
                const DWORD err = GetLastError();
                // Windows reports an empty subscription as ERROR_NO_MORE_ITEMS once and
                // as ERROR_INVALID_OPERATION on every further call until a new record
                // arrives. The latter is normal in the final poll, and in any poll whose
                // signalling record the previous drain had already taken.
                const bool empty = err == ERROR_NO_MORE_ITEMS || err == ERROR_TIMEOUT || err == ERROR_INVALID_OPERATION;
                if (!empty) {
                    LOG_WARN("Hardware errors: Windows WHEA subscription failed mid-run (error=%lu); further "
                             "hardware errors will not be noticed", err);
                    monitor.markDegraded();
                }
                return drained;
            }
            struct BatchGuard {
                decltype(&EvtClose) close_fn;
                EVT_HANDLE* handles;
                DWORD count;
                DWORD index = 0;
                ~BatchGuard() {
                    for (; index < count; ++index) {
                        if (handles[index]) close_fn(handles[index]);
                    }
                }
            } guard{close, events.data(), returned};
            for (; guard.index < returned; ++guard.index) {
                WheaEvent event;
                const bool parsed = parseWheaEvent(renderXml(events[guard.index]), event);
                close(events[guard.index]);
                events[guard.index] = nullptr;
                monitor.record(parsed ? classifyWheaEvent(event) : HardwareErrorClass::OTHER, 1,
                               parsed ? describeWheaEvent(event) : std::string("unreadable WHEA event"));
            }
            drained += returned;
            ++batches;
        }
        if (!final_poll) {
            // More events may still be queued; wake the next tick immediately.
            SetEvent(signal);
        } else {
            LOG_WARN("Hardware errors: Windows WHEA final drain reached %zu events; stopping drain to finish shutdown",
                     max_batches * events.size());
        }
        return drained;
    }
};

bool HardwareErrorMonitor::start() {
    // Critical, error and warning levels; informational records are no errors.
    return subscribe(L"System", L"*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and "
                                L"(Level=1 or Level=2 or Level=3)]]");
}

#ifdef TESTSMEM4U_TESTING
bool HardwareErrorMonitor::waitForRecords(uint32_t timeout_ms) {
    return source_ && WaitForSingleObject(source_->signal, timeout_ms) == WAIT_OBJECT_0;
}
#endif

bool HardwareErrorMonitor::subscribe(const wchar_t* channel, const wchar_t* query) {
    auto source = std::make_unique<Source>();
    if (!source->open(channel, query)) {
        const DWORD err = GetLastError();
        last_error_ = static_cast<uint32_t>(err);
        LOG_WARN("Hardware errors: cannot subscribe to Windows WHEA events (error=%lu); errors corrected by the "
                 "hardware (ECC, memory/fabric retries) will not be noticed", err);
        return false;
    }
    last_error_ = 0;
    source_ = std::move(source);
    LOG_INFO("Hardware errors: watching Windows WHEA events; reported memory and interconnect errors fail the run");
    return true;
}

#else

struct HardwareErrorMonitor::Source {
    static constexpr const char* root = "/sys/devices/system/edac/mc";
    static constexpr std::chrono::seconds interval{5};
    EdacTracker tracker{readEdacCounts(root)};
    std::chrono::steady_clock::time_point last_read = std::chrono::steady_clock::now();

    void collect(HardwareErrorMonitor& monitor, bool final_poll) {
        const auto now = std::chrono::steady_clock::now();
        if (!final_poll && now - last_read < interval) return;
        last_read = now;
        const EdacDelta delta = tracker.update(readEdacCounts(root));
        for (const auto& mc : delta.missing_controllers) {
            LOG_WARN("Hardware errors: EDAC controller %s became unreadable; keeping its previous baseline",
                     mc.c_str());
        }
        for (const auto& mc : delta.recovered_controllers) {
            LOG_INFO("Hardware errors: EDAC controller %s is readable again", mc.c_str());
        }
        for (const auto& mc : delta.reset_controllers) {
            LOG_WARN("Hardware errors: EDAC controller %s counter decreased (reset detected); rebasing", mc.c_str());
        }
        if (delta.corrected) {
            monitor.record(HardwareErrorClass::MEMORY, delta.corrected,
                           "EDAC corrected=" + std::to_string(delta.corrected) +
                               " total=" + std::to_string(delta.total_corrected));
        }
        if (delta.uncorrected) {
            monitor.record(HardwareErrorClass::MEMORY, delta.uncorrected,
                           "EDAC uncorrected=" + std::to_string(delta.uncorrected) +
                               " total=" + std::to_string(delta.total_uncorrected));
        }
    }
};

bool HardwareErrorMonitor::start() {
    auto source = std::make_unique<Source>();
    if (!source->tracker.controllers()) {
        LOG_INFO("Hardware errors: no EDAC memory controller in %s (no ECC memory or no driver loaded); errors "
                 "corrected by the hardware will not be noticed", Source::root);
        return false;
    }
    LOG_INFO("Hardware errors: watching %zu EDAC memory controller(s); reported memory errors fail the run",
             source->tracker.controllers());
    source_ = std::move(source);
    return true;
}

#endif

HardwareErrorMonitor::HardwareErrorMonitor() = default;
HardwareErrorMonitor::~HardwareErrorMonitor() = default;

void HardwareErrorMonitor::poll(bool final_poll) {
    if (source_ && !degraded_) source_->collect(*this, final_poll);
}

void HardwareErrorMonitor::record(HardwareErrorClass kind, uint64_t count, const std::string& detail) {
    if (!count) return;
    if (kind == HardwareErrorClass::OTHER) {
        counts_.other += count;
        if (++other_lines_ > kMaxOtherLines) return;
        LOG_WARN("Hardware errors: the hardware reported %llu error(s) outside the memory path (not counted as RAM "
                 "errors): %s%s", static_cast<unsigned long long>(count), detail.c_str(),
                 other_lines_ == kMaxOtherLines ? " (limit reached; further ones are only counted)" : "");
        return;
    }
    (kind == HardwareErrorClass::MEMORY ? counts_.memory : counts_.interconnect) += count;
    if (++relevant_lines_ > kMaxRelevantLines) return;
    LOG_ERROR("Hardware errors: the hardware reported %llu %s error(s): %s%s", static_cast<unsigned long long>(count),
              className(kind), detail.c_str(),
              relevant_lines_ == kMaxRelevantLines ? " (limit reached; further ones are only counted)" : "");
}

std::string HardwareErrorMonitor::summary() const {
    if (!active() && !degraded_ && !counts_.relevant() && !counts_.other) return "Hardware errors: not monitored";
    std::string text = "Hardware errors: memory=" + std::to_string(counts_.memory) +
                       " interconnect=" + std::to_string(counts_.interconnect) +
                       " other=" + std::to_string(counts_.other);
    if (degraded_) text += " (monitoring interrupted mid-run)";
    return text;
}

} // namespace testsmem4u
