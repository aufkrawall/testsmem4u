#include "HardwareErrorMonitor.h"
#include "Logger.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <filesystem>
#include <fstream>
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
    const size_t tag = xml.find("<EventID");
    if (tag == std::string_view::npos) return false;
    const size_t begin = xml.find('>', tag);
    if (begin == std::string_view::npos) return false;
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
        const auto read_count = [&](const char* file, uint64_t& total) {
            std::ifstream in(entry->path() / file);
            uint64_t value = 0;
            if (!(in >> value)) return false;
            total += value;
            return true;
        };
        const bool corrected = read_count("ce_count", counts.corrected);
        const bool uncorrected = read_count("ue_count", counts.uncorrected);
        if (corrected || uncorrected) ++counts.controllers;
    }
    return counts;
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

    bool open() {
        library = LoadLibraryExW(L"wevtapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library || !load(subscribe, "EvtSubscribe") || !load(next, "EvtNext") || !load(render, "EvtRender") ||
            !load(close, "EvtClose")) {
            return false;
        }
        signal = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!signal) return false;
        // Critical, error and warning levels; informational records are no errors.
        const wchar_t* query = L"*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and "
                               L"(Level=1 or Level=2 or Level=3)]]";
        subscription = subscribe(nullptr, signal, L"System", query, nullptr, nullptr, nullptr,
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
        if (WaitForSingleObject(signal, 0) != WAIT_OBJECT_0 && !final_poll) return;
        // Reset before draining: a record arriving meanwhile signals again.
        ResetEvent(signal);
        std::array<EVT_HANDLE, 16> events{};
        DWORD returned = 0;
        while (next(subscription, static_cast<DWORD>(events.size()), events.data(), 0, 0, &returned)) {
            for (DWORD i = 0; i < returned; ++i) {
                WheaEvent event;
                const bool parsed = parseWheaEvent(renderXml(events[i]), event);
                close(events[i]);
                monitor.record(parsed ? classifyWheaEvent(event) : HardwareErrorClass::OTHER, 1,
                               parsed ? "WHEA event " + std::to_string(event.id) + " " + event.detail
                                      : std::string("unreadable WHEA event"));
            }
        }
    }
};

bool HardwareErrorMonitor::start() {
    auto source = std::make_unique<Source>();
    if (!source->open()) {
        LOG_WARN("Hardware errors: cannot subscribe to Windows WHEA events (error=%lu); errors corrected by the "
                 "hardware (ECC, memory/fabric retries) will not be noticed", GetLastError());
        return false;
    }
    source_ = std::move(source);
    LOG_INFO("Hardware errors: watching Windows WHEA events; reported memory and interconnect errors fail the run");
    return true;
}

#else

struct HardwareErrorMonitor::Source {
    static constexpr const char* root = "/sys/devices/system/edac/mc";
    static constexpr std::chrono::seconds interval{5};
    EdacCounts last = readEdacCounts(root);
    std::chrono::steady_clock::time_point last_read = std::chrono::steady_clock::now();

    // Counters can be reset by an administrator; a smaller value starts anew.
    static uint64_t increase(uint64_t before, uint64_t now) { return now >= before ? now - before : now; }

    void collect(HardwareErrorMonitor& monitor, bool final_poll) {
        const auto now = std::chrono::steady_clock::now();
        if (!final_poll && now - last_read < interval) return;
        last_read = now;
        const EdacCounts current = readEdacCounts(root);
        const uint64_t corrected = increase(last.corrected, current.corrected);
        const uint64_t uncorrected = increase(last.uncorrected, current.uncorrected);
        last = current;
        if (corrected) {
            monitor.record(HardwareErrorClass::MEMORY, corrected,
                           "EDAC corrected=" + std::to_string(corrected) + " total=" + std::to_string(current.corrected));
        }
        if (uncorrected) {
            monitor.record(HardwareErrorClass::MEMORY, uncorrected, "EDAC uncorrected=" + std::to_string(uncorrected) +
                                                                        " total=" + std::to_string(current.uncorrected));
        }
    }
};

bool HardwareErrorMonitor::start() {
    auto source = std::make_unique<Source>();
    if (!source->last.controllers) {
        LOG_INFO("Hardware errors: no EDAC memory controller in %s (no ECC memory or no driver loaded); errors "
                 "corrected by the hardware will not be noticed", Source::root);
        return false;
    }
    LOG_INFO("Hardware errors: watching %zu EDAC memory controller(s); reported memory errors fail the run",
             source->last.controllers);
    source_ = std::move(source);
    return true;
}

#endif

HardwareErrorMonitor::HardwareErrorMonitor() = default;
HardwareErrorMonitor::~HardwareErrorMonitor() = default;

void HardwareErrorMonitor::poll(bool final_poll) {
    if (source_) source_->collect(*this, final_poll);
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
    if (!active() && !counts_.relevant() && !counts_.other) return "Hardware errors: not monitored";
    return "Hardware errors: memory=" + std::to_string(counts_.memory) +
           " interconnect=" + std::to_string(counts_.interconnect) + " other=" + std::to_string(counts_.other);
}

} // namespace testsmem4u
