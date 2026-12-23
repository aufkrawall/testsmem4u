#pragma once

// Hardware-reported errors: classification, event parsing, EDAC counters and
// their effect on a run.

void testHardwareErrorClassification() {
    using Class = HardwareErrorClass;
    // Zen 3 fabric-clock instability as logged by WHEA-Logger event 19.
    expect(classifyMachineCheck(0x982000000002080bULL) == Class::INTERCONNECT, "Bus/interconnect machine check");
    expect(classifyMachineCheck(0x1C0B) == Class::INTERCONNECT, "The filter flag (bit 12) does not hide a bus error");
    expect(classifyMachineCheck(0x8c00004000010090ULL) == Class::MEMORY &&
               classifyMachineCheck(0x109F) == Class::MEMORY && classifyMachineCheck(0x0285) == Class::MEMORY,
           "Memory-controller machine checks, filtered and extended codes included");
    for (uint64_t code : {0x0000ULL, 0x0005ULL, 0x0014ULL, 0x0150ULL, 0x0400ULL, 0x017AULL}) {
        expect(classifyMachineCheck(code) == Class::OTHER, "Internal, TLB and cache errors are not memory errors");
    }

    WheaEvent event;
    const std::string fabric =
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider "
        "Name='Microsoft-Windows-WHEA-Logger' Guid='{c26c4f3c-3f66-4e99-8f8a-39405cfed220}'/><EventID>19</EventID>"
        "<Version>0</Version><Level>3</Level></System><EventData><Data Name='ErrorSource'>1</Data><Data "
        "Name='ApicId'>4</Data><Data Name='MCABank'>27</Data><Data Name='MciStat'>0x982000000002080b</Data><Data "
        "Name='MciAddr'>0x0</Data><Data Name='ErrorType'>10</Data><Data Name='Length'>936</Data></EventData></Event>";
    expect(parseWheaEvent(fabric, event) && event.id == 19 && event.mci_status == 0x982000000002080bULL &&
               classifyWheaEvent(event) == Class::INTERCONNECT &&
               event.detail == "ErrorSource=1 ErrorType=10 ApicId=4 MCABank=27 MciStat=0x982000000002080b MciAddr=0x0",
           "A processor WHEA event is classified by its machine-check status");
    expect(parseWheaEvent("<System><EventID Qualifiers=\"0\">47</EventID></System><Data Name=\"PhysicalAddress\">"
                          "0x1f2e3d000</Data><Data Name=\"Row\"/>", event) &&
               event.id == 47 && !event.mci_status && classifyWheaEvent(event) == Class::MEMORY &&
               event.detail == "PhysicalAddress=0x1f2e3d000",
           "A memory WHEA event needs no machine-check status; empty fields are skipped");
    expect(parseWheaEvent("<EventID>49</EventID><Data Name='Bank'>21</Data><Data Name='MciStatus'>0x90</Data>", event) &&
               event.mci_status == 0x90U && classifyWheaEvent(event) == Class::MEMORY,
           "Corrected memory error events use their own field names");
    // AMD memory controllers report DRAM ECC errors with a code L3 errors share: not
    // counted as memory, but the log line must say so.
    event = {};
    event.id = 19;
    event.mci_status = 0xdc2040000000011bULL;
    event.detail = "MCABank=17";
    expect(classifyWheaEvent(event) == Class::OTHER &&
               describeWheaEvent(event).rfind("WHEA event 19 MCABank=17 (ambiguous code 0x011b", 0) == 0,
           "The machine-check code shared by L3 and AMD DRAM ECC errors is reported as ambiguous");
    event.mci_status = 0x982000000002080bULL;
    expect(describeWheaEvent(event) == "WHEA event 19 MCABank=17", "Unambiguous events carry no note");
    for (uint32_t id : {17U, 19U, 28U, 43U, 2U, 9999U}) {
        event = {};
        event.id = id;
        expect(classifyWheaEvent(event) == Class::OTHER, "PCI Express and unidentified events are not memory errors");
    }
    for (const char* broken : {"", "<EventID", "<EventID>", "<EventID/>", "<EventID>x</EventID>",
                               "<EventID></EventID>", "<EventID>99999999999</EventID>",
                               "<EventIDSomething>47</EventIDSomething>"}) {
        expect(!parseWheaEvent(broken, event), "Malformed WHEA XML is rejected");
    }
    expect(parseWheaEvent("<EventIDSomething>99</EventIDSomething><EventID>47</EventID>", event) && event.id == 47,
           "WHEA XML parser ignores tags that merely share the EventID prefix");
}

void testEdacCounters() {
    const std::filesystem::path root = std::filesystem::temp_directory_path() /
        ("testsmem4u-edac-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code error;
    expect(readEdacCounts(root.string()).controllers == 0, "A missing EDAC directory means no controller");
    const auto write = [&](const char* dir, const char* file, const char* text) {
        std::filesystem::create_directories(root / dir, error);
        std::ofstream(root / dir / file) << text;
    };
    write("mc0", "ce_count", "3\n");
    write("mc0", "ue_count", "1\n");
    write("mc1", "ce_count", "4\n");
    write("mc2", "ce_count", "unreadable\n");
    write("mc3", "ce_count", "-1\n");
    write("mc4", "ce_count", "5abc\n");
    write("mcp", "ce_count", "100\n");
    write("power", "ce_count", "100\n");
    const EdacCounts counts = readEdacCounts(root.string());
    expect(counts.controllers == 2 && counts.corrected == 7 && counts.uncorrected == 1 &&
               counts.per_controller.size() == 2,
           "EDAC counters are summed over valid memory-controller directories only");

    // Per-controller tracking: resetting one controller or losing a controller
    // transiently must not turn another controller's historical count into errors.
    EdacTracker tracker(counts);
    write("mc0", "ce_count", "0\n");
    const EdacDelta after_reset = tracker.update(readEdacCounts(root.string()));
    expect(after_reset.corrected == 0 && after_reset.uncorrected == 0 && after_reset.reset_controllers.size() == 1 &&
               after_reset.reset_controllers.front() == "mc0",
           "Resetting one EDAC controller does not count another controller's pre-existing errors");

    // Missing/unreadable controller keeps its baseline until it comes back.
    std::filesystem::remove_all(root / "mc1", error);
    const EdacDelta missing = tracker.update(readEdacCounts(root.string()));
    expect(missing.corrected == 0 && missing.uncorrected == 0 && missing.missing_controllers.size() == 1 &&
               missing.missing_controllers.front() == "mc1",
           "A transiently unreadable EDAC controller emits no phantom errors");
    const EdacDelta still_missing = tracker.update(readEdacCounts(root.string()));
    expect(still_missing.missing_controllers.empty(), "A missing EDAC controller is warned once");

    write("mc1", "ce_count", "6\n"); // baseline was 4 -> 2 real new errors
    const EdacDelta recovered = tracker.update(readEdacCounts(root.string()));
    expect(recovered.corrected == 2 && recovered.uncorrected == 0 && recovered.recovered_controllers.size() == 1 &&
               recovered.recovered_controllers.front() == "mc1",
           "A recovered EDAC controller resumes from its preserved baseline");

    // Reset followed by a real post-reset error counts only that controller's new error.
    write("mc1", "ce_count", "1\n");
    const EdacDelta reset_with_new = tracker.update(readEdacCounts(root.string()));
    expect(reset_with_new.corrected == 1 && reset_with_new.reset_controllers.size() == 1,
           "A single-controller reset counts only post-reset errors on that controller");
    std::filesystem::remove_all(root, error);
}

#ifdef _WIN32
// Real records through the Windows event log, because the signalling rules of its
// subscriptions are what a fake would get wrong: a monitor that never asked for
// records is never signalled, and saw every error only after the run. Writes two
// informational records to the Application log, which needs no elevation.
void testWindowsEventsReachARunningMonitor() {
    const std::wstring source = L"testsmem4u-selftest-" + std::to_wstring(GetCurrentProcessId());
    const std::wstring query = L"*[System[Provider[@Name='" + source + L"']]]";
    const std::unique_ptr<void, decltype(&DeregisterEventSource)> log(RegisterEventSourceW(nullptr, source.c_str()),
                                                                      &DeregisterEventSource);
    HardwareErrorMonitor live;
    if (!log || !live.startOnChannel(L"Application", query.c_str())) {
        const DWORD error = log ? live.lastError() : GetLastError();
        if (error == ERROR_ACCESS_DENIED) std::cout << "[SKIP] Windows Event Log access denied in this sandbox\n";
        else expect(false, "The Application log can be written and subscribed without elevation");
        return;
    }
    live.poll(); // the first poll of a run finds nothing
    for (uint64_t expected = 1; expected <= 2; ++expected) {
        const wchar_t* text = L"testsmem4u unit test record; no hardware error occurred.";
        // Event ID 47 is a corrected memory error in the WHEA provider's numbering.
        if (!ReportEventW(log.get(), EVENTLOG_INFORMATION_TYPE, 0, 47, nullptr, 1, 0, &text, nullptr)) {
            if (GetLastError() == ERROR_ACCESS_DENIED) std::cout << "[SKIP] Windows Event Log is read-only here\n";
            else expect(false, "A test record can be written to the Application log");
            return;
        }
        // Repeats only if a late signal belongs to a record that is already counted. A
        // degraded monitor no longer polls, so its signal would stay set forever.
        while (live.active() && live.counts().memory < expected && live.waitForRecords(10000)) live.poll();
        expect(live.counts().memory == expected && live.active(),
               "Windows signals a new record and a non-final poll counts it during the run");
        // Nothing is queued now. Neither poll may mistake that for a failed
        // subscription, and the next record must still arrive.
        live.poll(true);
        live.poll(true);
        expect(live.active() && !live.degraded() && live.counts().memory == expected,
               "Polling a drained subscription keeps the monitor healthy");
    }
}
#endif

void testHardwareErrorsFailTheRun() {
    auto guard = Platform::allocateMemoryRAII(size_t{64} * 1024, false, false, true);
    expect(guard.valid(), "Hardware-error suite allocation");
    if (!guard.valid()) return;
    MemoryRegion region{};
    region.base = guard.base();
    region.size = guard.size();
    std::map<uint32_t, TestConfig> configs;
    configs[0].function = "SimpleTest";
    configs[0].time_percent = 1;
    Config config;
    config.cores = 1;
    config.preset.time_percent = 100;
    using Class = HardwareErrorClass;
    for (const Class kind : {Class::MEMORY, Class::INTERCONNECT, Class::OTHER}) {
        // Halting: an endless run ends only because the monitor saw the error.
        // OTHER errors never stop a run, so that case uses a finite one.
        const bool relevant = kind != Class::OTHER;
        config.cycles = relevant ? 0 : 1;
        config.halt_on_error = true;
        TestContext ctx;
        bool recorded = false;
        ctx.hardware_error_hook = [&](HardwareErrorMonitor& monitor) {
            if (!recorded) monitor.record(kind, 2, "injected");
            recorded = true;
        };
        const auto result = TestEngine::executeSuite(config, region, {0}, configs, &ctx);
        expect(recorded && result.total_errors() == 0 && result.hardware_errors() == (relevant ? 2U : 0U) &&
                   result.hardware_other_errors == (relevant ? 0U : 2U) &&
                   result.stop_reason == (relevant ? "halt on error" : "cycles") &&
                   resolveRunExitCode(config, result) == (relevant ? 1 : 0),
               "Hardware-reported memory-path errors halt and fail a run without data mismatches; others do not");
    }
    HardwareErrorMonitor monitor;
    for (int i = 0; i < 100; ++i) monitor.record(Class::MEMORY, 3, "storm");
    monitor.record(Class::OTHER, 0, "nothing");
    expect(monitor.counts().memory == 300 && monitor.counts().other == 0 && !monitor.active() &&
               monitor.summary() == "Hardware errors: memory=300 interconnect=0 other=0",
           "Every hardware error is counted although only the first ones are logged");
    monitor.markDegraded();
    expect(!monitor.active() && monitor.degraded() && monitor.counts().memory == 300 &&
               monitor.summary() == "Hardware errors: memory=300 interconnect=0 other=0 (monitoring interrupted mid-run)",
           "A degraded hardware monitor preserves recorded counts and notes the interruption");
#ifdef _WIN32
    HardwareErrorMonitor live;
    if (live.start()) {
        expect(live.active() && !live.degraded(), "Windows WHEA events can be subscribed without elevation");
        live.poll();
        live.poll(true);
        live.poll(true); // an already drained subscription reports a different error code
        expect(live.active() && !live.degraded(), "Polling without new WHEA events keeps the monitor healthy");
    } else if (live.lastError() == ERROR_ACCESS_DENIED) {
        std::cout << "[SKIP] Windows Event Log access denied in this sandbox\n";
    } else {
        expect(false, "Windows WHEA events can be subscribed without elevation");
    }
#endif
}
