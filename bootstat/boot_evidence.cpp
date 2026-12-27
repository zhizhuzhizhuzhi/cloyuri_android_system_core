// SPDX-License-Identifier: Apache-2.0
#include "boot_evidence.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace cloyuri::boot_evidence {
namespace {
constexpr char kRoot[] = "/data/misc/cloyuri_boot_evidence";
constexpr size_t kConsoleCap = 2 * 1024 * 1024;
constexpr size_t kFilteredCap = 16 * 1024;
constexpr size_t kArtifactTotalCap = 4 * 1024 * 1024;
constexpr size_t kEarlyRecordCap = kArtifactTotalCap + 128 * 1024;
constexpr size_t kKernelScanCap = 256 * 1024;
constexpr size_t kListCap = 128;
constexpr size_t kScanCap = 1024;
constexpr size_t kHeaderCap = 4 * 1024;
constexpr int kRecords = 4;

class Fd {
  public:
    explicit Fd(int fd) : fd_(fd) {}
    ~Fd() { if (fd_ >= 0) close(fd_); }
    int get() const { return fd_; }
    bool ok() const { return fd_ >= 0; }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

  private:
    int fd_;
};

std::string ReadBounded(int dir, const char* name, size_t cap) {
    Fd fd(openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    std::string input;
    if (!fd.ok()) return input;
    char buf[4096];
    while (input.size() < cap) {
        const size_t remain = cap - input.size();
        const ssize_t n = read(fd.get(), buf, std::min(sizeof(buf), remain));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        input.append(buf, static_cast<size_t>(n));
    }
    return input;
}

struct Probe {
    std::string status;
    std::string data;
};
Probe ReadArtifact(const std::string& name, size_t cap) {
    const std::string path = "/sys/fs/pstore/" + name;
    Fd fd(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    if (!fd.ok()) {
        if (errno == ENOENT || errno == ENODEV) return {"absent", {}};
        if (errno == EACCES || errno == EPERM) return {"inaccessible", {}};
        return {"open-error", {}};
    }
    if (cap == 0) return {"quota-exhausted", {}};
    struct stat st = {};
    if (fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) return {"unsupported-type", {}};

    Probe out{"absent-empty", {}};
    char buf[4096];
    while (out.data.size() <= cap) {
        const size_t remain = cap + 1 - out.data.size();
        const ssize_t n = read(fd.get(), buf, std::min(sizeof(buf), remain));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            out.status = out.data.empty() ? "read-error" : "partial-read-error";
            return out;
        }
        if (!n) break;
        out.data.append(buf, static_cast<size_t>(n));
    }
    if (out.data.size() > cap) {
        out.data.resize(cap);
        out.status = "truncated";
    } else if (!out.data.empty()) {
        out.status = "captured";
    }
    return out;
}

constexpr std::string_view kFamilies[] = {"console", "pmsg", "dmesg", "ftrace"};
bool IsPstoreSource(std::string_view name, std::string_view family) {
    const std::string base = std::string(family) + "-ramoops";
    if (name.substr(0, base.size()) != base) return false;
    name.remove_prefix(base.size());
    if (name.empty()) return true;
    if (name.front() != '-') return false;
    name.remove_prefix(1);
    size_t n = 0;
    while (n < name.size() && name[n] >= '0' && name[n] <= '9' && n < 10) ++n;
    if (!n) return false;
    name.remove_prefix(n);
    return name.empty() || name == ".enc.z" || name == ".z";
}

std::vector<std::string> ListSources(std::string* status) {
    std::vector<std::string> result;
    const int raw = open("/sys/fs/pstore", O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (raw < 0) {
        *status = errno == EACCES || errno == EPERM ? "inaccessible" : "unavailable";
    } else {
        DIR* dir = fdopendir(raw);
        if (dir != nullptr) {
            *status = "enumerated";
            size_t scanned = 0;
            for (; scanned < kScanCap && result.size() < kListCap; ++scanned) {
                errno = 0;
                const auto* ent = readdir(dir);
                if (!ent) {
                    if (errno != 0) *status = "partial-enumeration-error";
                    break;
                }
                for (const auto family : kFamilies) {
                    if (IsPstoreSource(ent->d_name, family)) {
                        result.emplace_back(ent->d_name);
                        break;
                    }
                }
            }
            if (scanned == kScanCap || result.size() == kListCap) *status = "enumeration-capped";
            closedir(dir);
        } else {
            *status = "open-directory-error";
            close(raw);
        }
    }
    if (*status != "enumerated") {
        // Even if the directory cannot be listed, check the documented default names.
        for (const auto family : kFamilies) {
            result.push_back(std::string(family) + "-ramoops");
            result.push_back(std::string(family) + "-ramoops-0");
        }
    }
    // Preserve the proven console and pmsg runs before optional compressed/crash traces.
    auto rank = [](const std::string& val) {
        for (size_t i = 0; i < sizeof(kFamilies) / sizeof(kFamilies[0]); ++i) {
            if (IsPstoreSource(val, kFamilies[i])) return i;
        }
        return sizeof(kFamilies) / sizeof(kFamilies[0]);
    };
    std::sort(result.begin(), result.end(), [&](const auto& x, const auto& y) {
        const auto a = rank(x), b = rank(y);
        return a == b ? x < y : a < b;
    });
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

std::string KernelEvidence() {
    // klogctl READ_ALL is read-only and bootstat already has syslog_read. Do not retain
    // the live ring or collect application log buffers, even on debug builds.
    std::string buf(kKernelScanCap, '\0');
    constexpr int kReadAll = 3;
    const int n = klogctl(kReadAll, buf.data(), static_cast<int>(buf.size()));
    if (n <= 0) {
        return n < 0 && (errno == EPERM || errno == EACCES)
                ? "current_kernel_filtered=inaccessible\n" : "current_kernel_filtered=unavailable\n";
    }
    buf.resize(static_cast<size_t>(n));
    const auto selected = Filter(buf);
    std::string out = selected.empty() ? "current_kernel_filtered=no-allowlisted-records\n"
                                       : "current_kernel_filtered=captured\n";
    out += "current_kernel_read_at_cap=" + std::to_string(buf.size() == kKernelScanCap);
    out += "\ncurrent_kernel_filtered_at_cap=" + std::to_string(selected.size() == kFilteredCap);
    out += "\n-- current kernel selected PMIC/reset records --\n" + selected;
    return out;
}

std::string PreviousArtifacts() {
    std::string listing;
    const auto sources = ListSources(&listing);
    std::string registry = "pstore_registry=console,pmsg,dmesg,ftrace-ramoops\n";
    registry += "pstore_enumeration=" + listing + "\n";
    registry += "prior_system_dropbox=not-granted-to-bootstat; unchanged-stock-store\n";
    registry += "prior_process_tombstones=not-granted-to-bootstat; unchanged-stock-store\n";
    registry += "persistent_pmic_node=no-verified-driver-path; check-selected-kernel-records\n";
    std::string artifacts;
    size_t total = 0;
    size_t previousSelectedBytes = 0;
    for (const auto family : kFamilies) {
        int found = 0;
        int captured = 0;
        for (const auto& file : sources) {
            if (!IsPstoreSource(file, family)) continue;
            ++found;
            auto item = ReadArtifact(file, std::min(kConsoleCap, kArtifactTotalCap - total));
            registry += "pstore " + file + " status=" + item.status
                    + " captured_bytes=" + std::to_string(item.data.size()) + "\n";
            if (!item.data.empty()) {
                ++captured;
                total += item.data.size();
                if (family == "console") {
                    auto relevant = Filter(item.data);
                    relevant.resize(std::min(relevant.size(), kFilteredCap - previousSelectedBytes));
                    previousSelectedBytes += relevant.size();
                    registry += "previous_console_filtered_at_cap="
                            + std::to_string(previousSelectedBytes == kFilteredCap) + "\n";
                    registry += "-- previous console selected PMIC/reset records --\n"
                            + relevant + "-- end selected records --\n";
                }
                artifacts += "\n-- artifact " + file + " bytes="
                        + std::to_string(item.data.size()) + " --\n";
                artifacts += item.data; // Exact bytes; do not decode historic pmsg or compressed dumps.
                artifacts += "\n-- end artifact --\n";
            }
        }
        registry += "pstore_family " + std::string(family) + " matched=" + std::to_string(found)
                + " captured=" + std::to_string(captured) + "\n";
    }
    return registry + artifacts;
}

bool WriteAll(int fd, std::string_view value) {
    while (!value.empty()) {
        const ssize_t n = write(fd, value.data(), value.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        value.remove_prefix(static_cast<size_t>(n));
    }
    return fsync(fd) == 0;
}

std::string Sanitized(std::string value) {
    value.resize(std::min<size_t>(128, value.size()));
    for (char& c : value) {
        if (c < 32 || c > 126) c = '?';
    }
    return value;
}

bool ValidBootId(std::string_view value) {
    if (value.size() != 36) return false;
    for (size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool IsEvidence(std::string_view line) {
    constexpr std::string_view kMarkers[] = {
        "PMIC PON log:", "PMIC PON log parsing failed", "Waiting on PS_HOLD",
        "Failed to deassert_ps_hold", "qcom-wdt", "msm_watchdog", "watchdog: watchdog",
        "watchdog bite", "Watchdog bite", "CLOYURI_INIT_SHUTDOWN_INTENT v=1 op=",
        "CLOYURI_INIT_SHUTDOWN_RETURNED v=1",
    };
    for (const auto marker : kMarkers) {
        if (line.find(marker) != std::string_view::npos) return true;
    }
    return false;
}

std::string RecordName(int n, bool complete) {
    return "boot-" + std::to_string(n) + (complete ? ".complete" : ".early");
}

bool Stage(int dir, const char* tmp, std::string_view contents) {
    // A previous invocation may have been timed out. Never open or follow a stale temporary file.
    if (unlinkat(dir, tmp, 0) != 0 && errno != ENOENT) return false;
    Fd f(openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!f.ok()) return false;
    if (WriteAll(f.get(), contents)) return true;
    unlinkat(dir, tmp, 0);
    return false;
}

bool Rotate(int dir) {
    for (bool complete : {false, true}) {
        // Only the fixed four generation names can be touched.
        for (int n = kRecords - 1; n > 0; --n) {
            const auto old = RecordName(n - 1, complete);
            const auto next = RecordName(n, complete);
            if (renameat(dir, old.c_str(), dir, next.c_str()) == 0) continue;
            if (errno != ENOENT) return false;
            if (unlinkat(dir, next.c_str(), 0) != 0 && errno != ENOENT) return false;
        }
    }
    return true;
}

std::string Header(bool complete, std::string_view id, PropertyReader property) {
    std::string out = "version=1\nboot_id=";
    out.append(id);
    out += "\nphase=";
    out += complete ? "complete\n" : "early\n";
    out += "realtime_utc_s=" + std::to_string(time(nullptr)) + "\n";
    struct timespec boot_time = {};
    if (clock_gettime(CLOCK_BOOTTIME, &boot_time) == 0) {
        out += "elapsed_boot_s=" + std::to_string(boot_time.tv_sec) + "\n";
    }
    for (const auto key : {"ro.boot.bootreason", "sys.boot.reason", "sys.boot.reason.last",
                           "ro.boot.hardware.sku", "ro.product.device"}) {
        out += std::string(key) + "=" + Sanitized(property(key)) + "\n";
    }
    return out;
}
}  // namespace

std::string Filter(std::string_view console) {
    std::string out;
    while (!console.empty() && out.size() < kFilteredCap) {
        const size_t end = console.find('\n');
        const auto line = console.substr(0, end);
        if (IsEvidence(line)) {
            size_t count = std::min({line.size(), size_t{512}, kFilteredCap - out.size() - 1});
            for (const char c : line.substr(0, count)) {
                out.push_back(c < 32 || c > 126 ? '?' : c);
            }
            out.push_back('\n');
        }
        if (end == std::string_view::npos) break;
        console.remove_prefix(end + 1);
    }
    return out;
}

int Capture(bool complete, PropertyReader property) {
    if (geteuid() != 0 || property("ro.cloyuri.boot_evidence") != "1") return 0;
    alarm(4);
    umask(077);
    std::string id = ReadBounded(AT_FDCWD, "/proc/sys/kernel/random/boot_id", 64);
    if (!id.empty() && id.back() == '\n') id.pop_back();
    if (!ValidBootId(id)) return 1;

    Fd dir(open(kRoot, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    struct stat st = {};
    if (!dir.ok() || fstat(dir.get(), &st) != 0 || st.st_uid != 0 || (st.st_mode & 077) != 0) {
        return 1;
    }
    Fd lock(openat(dir.get(), ".lock", O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_RDWR, 0600));
    if (!lock.ok() || flock(lock.get(), LOCK_EX | LOCK_NB) != 0) return 1;

    auto early = RecordName(0, false);
    const std::string present = ReadBounded(dir.get(), early.c_str(), kHeaderCap);
    const std::string stamp = "version=1\nboot_id=" + id + "\n";
    if (present.compare(0, stamp.size(), stamp) != 0) {
        const std::string record = Header(false, id, property) + KernelEvidence() + PreviousArtifacts();
        if (record.size() > kEarlyRecordCap) return 1;
        if (!Stage(dir.get(), ".next-early", record) || !Rotate(dir.get()) ||
            renameat(dir.get(), ".next-early", dir.get(), early.c_str()) != 0) return 1;
    }
    if (complete) {
        const auto late = RecordName(0, true);
        if (!Stage(dir.get(), ".next-complete", Header(true, id, property)) ||
            renameat(dir.get(), ".next-complete", dir.get(), late.c_str()) != 0) return 1;
    }
    return fsync(dir.get()) == 0 ? 0 : 1;
}
}  // namespace cloyuri::boot_evidence
