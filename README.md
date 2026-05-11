
# Anti‑Sandbox 

**Disclaimer:** This document is for **educational purposes only**.  
It describes common techniques used by security researchers to understand how malware detects analysis environments.  
Do not use this knowledge to develop or distribute malicious software.

---

## Table of Contents

1. [RAM Size](#1-ram-size)
2. [CPU Core Count](#2-cpu-core-count)
3. [Disk Size](#3-disk-size)
4. [Screen Resolution](#4-screen-resolution)
5. [Mouse Movement](#5-mouse-movement)
6. [System Uptime](#6-system-uptime)
7. [User Idle Time](#7-user-idle-time)
8. [Time Acceleration](#8-time-acceleration)
9. [VM Registry Keys](#9-vm-registry-keys)
10. [VM Files](#10-vm-files)
11. [VM Processes](#11-vm-processes)
12. [VM Services](#12-vm-services)
13. [BIOS Strings](#13-bios-strings)
14. [MAC Address](#14-mac-address)
15. [Hypervisor CPUID Bit](#15-hypervisor-cpuid-bit)
16. [Debug Ports](#16-debug-ports)
17. [Sandbox Artifacts](#17-sandbox-artifacts)
18. [Hostname](#18-hostname)
19. [Recent Files](#19-recent-files)
20. [Keyboard Activity](#20-keyboard-activity)
21. [API Hooking Detection](#21-api-hooking-detection)
22. [Memory Write‑Watch Detection](#22-memory-write-watch-detection)
23. [CPUID Vendor String](#23-cpuid-vendor-string)
24. [Analysis Tools Processes](#24-analysis-tools-processes)
25. [Overall Considerations](#overall-considerations)

---

## 1. RAM Size

**Function:** `check_ram_size()`

```c
int check_ram_size() {
    MEMORYSTATUSEX mem;
    mem.dwLength = sizeof(mem);
    GlobalMemoryStatusEx(&mem);
    return (mem.ullTotalPhys < 4ULL * 1024 * 1024 * 1024);
}
```

**What it detects:** Total physical RAM < 4 GB.  
**Why it works:** Many automated sandboxes run with minimal resources (1–2 GB) to maximise density.  
**Limitations:** Modern analysis machines often have ≥4 GB. False positives on older genuine hardware.

---

## 2. CPU Core Count

**Function:** `check_cpu_cores()`

```c
int check_cpu_cores() {
    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);
    return (sysInfo.dwNumberOfProcessors <= 2);
}
```

**What it detects:** ≤ 2 logical processors.  
**Why it works:** Lightweight VMs are often configured with 1–2 vCPUs.  
**Limitations:** Many legitimate laptops have 2 cores (4 threads), so false positives are likely. Modern sandboxes often exceed 2 cores.

---

## 3. Disk Size

**Function:** `check_disk_size()`

```c
int check_disk_size() {
    ULARGE_INTEGER freeBytesAvailable, totalNumberOfBytes, totalNumberOfFreeBytes;
    if (GetDiskFreeSpaceExA("C:\\", &freeBytesAvailable,
                            &totalNumberOfBytes, &totalNumberOfFreeBytes)) {
        return (totalNumberOfBytes.QuadPart < 60ULL * 1024 * 1024 * 1024);
    }
    return 0;
}
```

**What it detects:** System drive smaller than 60 GB.  
**Why it works:** Sandboxes often use small virtual disks to save space.  
**Limitations:** Can be easily increased; thin provisioning drives may still report a larger size than physically allocated.

---

## 4. Screen Resolution

**Function:** `check_screen_resolution()`

```c
int check_screen_resolution() {
    int width  = GetSystemMetrics(SM_CXSCREEN);
    int height = GetSystemMetrics(SM_CYSCREEN);
    return (width < 1024 || height < 768);
}
```

**What it detects:** Resolution below 1024×768.  
**Why it works:** Unattended sandboxes may have no monitor or use low defaults (e.g. 800×600).  
**Limitations:** Some embedded systems or VMs without display drivers report low resolutions. Also, DPI scaling can mislead.

---

## 5. Mouse Movement

**Function:** `check_mouse_movement()`

```c
int check_mouse_movement() {
    POINT p1, p2;
    if (!GetCursorPos(&p1)) return 0;
    Sleep(5000);
    if (!GetCursorPos(&p2)) return 0;
    return (p1.x == p2.x && p1.y == p2.y);
}
```

**What it detects:** No mouse movement in 5 seconds.  
**Why it works:** Automated sandboxes rarely simulate human mouse movement.  
**Limitations:** Trivially bypassed by injecting simple cursor movements. Also, 5 seconds is a huge delay, making the sample easy to flag.

---

## 6. System Uptime

**Function:** `check_system_uptime()`

```c
int check_system_uptime() {
    ULONGLONG uptime_ms = GetTickCount64();
    ULONGLONG uptime_sec = uptime_ms / 1000;
    return (uptime_sec < 10 * 60);
}
```

**What it detects:** System running for less than 10 minutes.  
**Why it works:** Sandboxes are often freshly started before each analysis.  
**Limitations:** Can be spoofed by manipulating the tick count or by simply letting the VM run longer before analysis.

---

## 7. User Idle Time

**Function:** `check_user_idle()`

```c
int check_user_idle() {
    LASTINPUTINFO lii;
    lii.cbSize = sizeof(LASTINPUTINFO);
    if (!GetLastInputInfo(&lii)) return 0;
    DWORD idle_ms = GetTickCount() - lii.dwTime;
    return (idle_ms > 10 * 60 * 1000);
}
```

**What it detects:** No keyboard or mouse input for over 10 minutes.  
**Why it works:** In a real user machine, input is frequent; sandboxes usually have none.  
**Limitations:** Idle periods happen on real machines; 10 minutes is quite aggressive and can easily be simulated.

---

## 8. Time Acceleration

**Function:** `check_time_acceleration()`

```c
int check_time_acceleration() {
    time_t start = time(NULL);
    Sleep(3000);
    time_t end = time(NULL);
    time_t elapsed = end - start;
    return (elapsed < 2 || elapsed > 4);
}
```

**What it detects:** Time manipulation – sandboxes may skip Sleep calls to speed up analysis.  
**Why it works:** If Sleep is skipped, elapsed real time will be near 0.  
**Limitations:** `time()` has 1‑second resolution; 3000 ms sleep gives a window of 2‑4 seconds, which is very coarse. Many sandboxes now use hooking that makes Sleep behave normally while still accelerating the sample internally.

---

## 9. VM Registry Keys

**Function:** `check_vm_registry()`

```c
int check_vm_registry() {
    // Checks for VMware Tools, VirtualBox Guest Additions,
    // and SCSI identifiers containing "VMWARE" or "VBOX".
}
```

**What it detects:** Registry entries created by virtualization tools.  
**Why it works:** VMware Tools and VirtualBox Guest Additions add well‑known keys.  
**Limitations:** Only a few keys are checked; customised or un-enlightened VMs lack them; easily hidden by hooking.

---

## 10. VM Files

**Function:** `check_vm_files()`

```c
int check_vm_files() {
    // Checks for driver and DLL files like VBoxMouse.sys,
    // VBoxGuest.sys, and several others.
}
```

**What it detects:** Presence of VirtualBox driver files.  
**Why it works:** If VirtualBox Guest Additions are installed, these files exist in `System32\drivers`.  
**Limitations:** Only covers VirtualBox; VMware uses different driver names (e.g. `vm3dgl.dll`). Easily deleted or hidden.

---

## 11. VM Processes

**Function:** `check_vm_processes()`

```c
int check_vm_processes() {
    // Searches for process names: vmtoolsd.exe, vboxservice.exe, etc.
}
```

**What it detects:** Running processes belonging to virtualization suites.  
**Why it works:** These background processes are almost always present when guest tools are installed.  
**Limitations:** Very short list; many sandboxes do not install the full suite or rename processes.

---

## 12. VM Services

**Function:** `check_vm_services()`

```c
int check_vm_services() {
    // Tries to open "VMTools", "VBoxService", "xensvc".
}
```

**What it detects:** Installed services of common VM platforms.  
**Why it works:** Services are harder to hide than files because they appear in the service manager.  
**Limitations:** Again limited list; sandboxes may not run these services.

---

## 13. BIOS Strings

**Function:** `check_bios_strings()`

```c
int check_bios_strings() {
    // Reads SystemManufacturer and SystemProductName from
    // HARDWARE\DESCRIPTION\System\BIOS.
}
```

**What it detects:** BIOS strings containing “VMware”, “VirtualBox”, “Xen”, “QEMU”, “innotek”.  
**Why it works:** Non‑obfuscated VMs expose their platform in the BIOS identifiers.  
**Limitations:** Easily changed in VM configuration or by hooking the registry read.

---

## 14. MAC Address

**Function:** `check_mac_address()`

```c
int check_mac_address() {
    // Compares the first 3 bytes of network adapters against
    // known OUI prefixes (VMware, VirtualBox, Hyper‑V, etc.).
}
```

**What it detects:** Presence of a network adapter with a known virtualization vendor OUI.  
**Why it works:** Virtual NICs often use hardcoded or range‑limited MAC addresses.  
**Limitations:** OUIs can be spoofed; the list is not exhaustive.

---

## 15. Hypervisor CPUID Bit

**Function:** `check_hypervisor_cpuid()`

```c
int check_hypervisor_cpuid() {
    int cpuInfo[4];
    __cpuid(cpuInfo, 1);
    return (cpuInfo[2] >> 31) & 1;
}
```

**What it detects:** The 31st bit of ECX after CPUID leaf 1 indicates “hypervisor present”.  
**Why it works:** This bit is set by real hypervisors (unless explicitly masked).  
**Limitations:** It can be cleared by modifying the hypervisor configuration or hooking the CPUID instruction.

---

## 16. Debug Ports

**Function:** `check_debug_ports()`

```c
int check_debug_ports() {
    // Tries to connect to localhost on ports 1016, 5002, 8000, 1337, 4444, 5555.
}
```

**What it detects:** Sandbox management or debugging ports.  
**Why it works:** Some sandboxes use these ports for communication or debugging.  
**Limitations:** Modern sandboxes avoid well‑known ports; this check is outdated and noisy.

---

## 17. Sandbox Artifacts

**Function:** `check_sandbox_artifacts()`

```c
int check_sandbox_artifacts() {
    // Checks for directories like "C:\analysis", "C:\sandbox", etc.
}
```

**What it detects:** Known analysis folders.  
**Why it works:** Some automated systems use predictable paths for logs or tools.  
**Limitations:** Most sandboxes now use dynamic or hidden directories; easily avoided.

---

## 18. Hostname

**Function:** `check_hostname()`

```c
int check_hostname() {
    // Converts hostname to lowercase and checks against words like
    // "sandbox", "virus", "malware", "cuckoo", "analysis", "lab",
    // "test", "vm-", "john-pc", "sample".
}
```

**What it detects:** Hostnames that suggest an analysis environment.  
**Why it works:** Administrators often name machines descriptively.  
**Limitations:** High false positive rate – “john‑pc” is a normal Windows hostname; “test” and “sample” are generic. Many sandboxes use randomised hostnames.

---

## 19. Recent Files

**Function:** `check_recent_files()`

```c
int check_recent_files() {
    // Counts .lnk files in the Recent folder; flags < 5.
}
```

**What it detects:** Sparse recent document list.  
**Why it works:** Fresh sandbox with no user activity will have very few shortcuts.  
**Limitations:** A newly imaged real machine also has few recent files. Can be pre‑seeded.

---

## 20. Keyboard Activity

**Function:** `check_keyboard_used()`

```c
int check_keyboard_used() {
    // Polls GetAsyncKeyState for 3 seconds.
}
```

**What it detects:** Absence of any key press during a 3‑second polling loop.  
**Why it works:** A real user is expected to press keys occasionally.  
**Limitations:** High CPU usage; easily simulated; a real machine left idle for 3 seconds fails.

---

## 21. API Hooking Detection

**Function:** `check_api_hooking()`

```c
int check_api_hooking() {
    // Looks at first bytes of NtCreateFile for jmp (0xE9),
    // jmp [addr] (0xFF 0x25), or hot‑patch mov edi, edi; jmp.
}
```

**What it detects:** Simple inline hooks placed on `NtCreateFile`.  
**Why it works:** Some sandboxes hook this high‑level API to monitor file operations.  
**Limitations:** Advanced hooking is applied at the syscall level, deeper than `ntdll.dll`. Also, Microsoft’s own hot‑patching can produce false positives.

---

## 22. Memory Write‑Watch Detection

**Function:** `check_memory_watch()`

```c
int check_memory_watch() {
    // Allocates MEM_WRITE_WATCH memory, writes, then calls GetWriteWatch.
    // Flags if more than one page was “touched” (possible external monitor).
}
```

**What it detects:** External monitoring of write‑watch pages.  
**Why it works:** If a sandbox has set up its own write‑watch tracking on the same page, the count might be unexpectedly high.  
**Limitations:** Unconventional technique that itself may raise suspicion; prone to interference from normal system activity.

---

## 23. CPUID Vendor String

**Function:** `check_cpuid_vendor()`

```c
int check_cpuid_vendor() {
    // CPUID leaf 0 returns the vendor string. Checks for "KVM",
    // "VMware", "VBoxVBox", "Xen", "Microsoft", "QEMU".
}
```

**What it detects:** Hypervisor vendor string exposed via CPUID.  
**Why it works:** Most hypervisors leave a recognisable signature unless concealed.  
**Limitations:** Can be spoofed by modifying the CPUID response in the hypervisor.

---

## 24. Analysis Tools Processes

**Function:** `check_analysis_tools()`

```c
int check_analysis_tools() {
    // Looks for processes like procmon.exe, wireshark.exe,
    // ollydbg.exe, x64dbg.exe, ida.exe, etc.
}
```

**What it detects:** Running analysis or debugging tools.  
**Why it works:** If a human analyst is inspecting the sample, such tools might be active.  
**Limitations:** In automated sandboxes, these are rarely running interactively. Process names can be renamed.

---

## Overall Considerations

- **Educational relevance:** This collection illustrates the most common detection strategies used in real‑world malware.  
- **Real‑world weakness:** Modern sandboxes routinely defeat all of these checks via:
  - **API hooking** – returning fake system information.
  - **Environment modification** – adding false mouse movement, recent files, etc.
  - **CPUID shadowing** – hiding the hypervisor bit and vendor string.
- **No single check is reliable.** A combination of checks increases confidence, but a weighted, probabilistic approach (scoring) is needed.  
- **This code is provided for learning and defensive testing only.** Understanding these techniques helps security professionals build better detection and evasion‑resistant analysis systems.

---

**Remember:**  
> The content here is meant to help you *understand* attack patterns so you can defend against them.  
> **Do not use it to create or enhance malware.** Unauthorised access to computer systems is illegal.

