/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <filesystem>

#include "battery_monitor_internal.h"

#include <android-base/file.h>
#include <gtest/gtest.h>

using namespace android;

TEST(BatteryMonitor, SanitizeSerialNumber) {
    ASSERT_EQ(sanitizeSerialNumber("abcd1234"), "ABCD1234");
    ASSERT_EQ(sanitizeSerialNumber("ABCD1234"), "ABCD1234");
    ASSERT_EQ(sanitizeSerialNumber("H+-"), "H2B2D");
}

TEST(BatteryMonitor, GetBooleanField) {
    std::string filename =
            std::filesystem::temp_directory_path().string() + "/GetBooleanField.XXXXXX";
    base::unique_fd f(mkstemp(filename.data()));
    ASSERT_TRUE(f.ok());

    ASSERT_TRUE(base::WriteStringToFd("0\n", f));
    EXPECT_FALSE(getBooleanField(String8(filename)));

    ASSERT_EQ(lseek(f.get(), 0, SEEK_SET), 0);
    ASSERT_TRUE(base::WriteStringToFd("1\n", f));
    EXPECT_TRUE(getBooleanField(String8(filename)));

    // Anything not beginning with '0' is true.
    ASSERT_EQ(lseek(f.get(), 0, SEEK_SET), 0);
    ASSERT_TRUE(base::WriteStringToFd("7654321", f));
    EXPECT_TRUE(getBooleanField(String8(filename)));

    // Failure to read (in this case, something that's not a file) is false.
    EXPECT_FALSE(getBooleanField(String8(".")));
}

// Exercise the real sysfs reader in a private mount namespace. No production
// power_supply files are changed, and the namespace dies with the test child.
#include <sched.h>
#include <sys/mount.h>
#include <healthd/BatteryMonitor.h>
#include <aidl/android/hardware/health/HealthInfo.h>
#include <healthd/healthd.h>

TEST(BatteryMonitor, ChargerDiscoveredAfterInit) {
    ASSERT_EXIT({
        if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) _exit(90);
        TemporaryDir dir;
        const std::string root = dir.path;
        auto put = [&](const std::string& name, const std::string& value) {
            if (!base::WriteStringToFile(value, root + "/" + name)) _exit(91);
        };
        std::filesystem::create_directory(root + "/battery");
        put("battery/type", "Battery");
        put("battery/present", "1");
        put("battery/capacity", "50");
        put("battery/status", "Charging");
        if (mount(root.c_str(), "/sys/class/power_supply", nullptr, MS_BIND, nullptr)) _exit(92);
        healthd_config config{};
        BatteryMonitor monitor;
        monitor.init(&config);
        monitor.updateValues();
        if (monitor.getHealthInfo().chargerUsbOnline) _exit(1);
        std::filesystem::create_directory(root + "/usb");
        put("usb/type", "Unknown");
        put("usb/online", "1");
        put("usb/current_max", "500000");
        put("usb/voltage_max", "5000000");
        monitor.updateValues();
        if (monitor.getHealthInfo().chargerUsbOnline) _exit(2);
        put("usb/type", "USB");
        monitor.updateValues();
        if (!monitor.getHealthInfo().chargerUsbOnline || monitor.getHealthInfo().maxChargingCurrentMicroamps != 500000) _exit(3);
        put("usb/online", "0");
        monitor.updateValues();
        if (monitor.getHealthInfo().chargerUsbOnline || monitor.getHealthInfo().maxChargingCurrentMicroamps) _exit(4);
        put("usb/type", "USB_PD");
        put("usb/online", "1");
        monitor.updateValues();
        if (!monitor.getHealthInfo().chargerAcOnline || monitor.getHealthInfo().chargerUsbOnline) _exit(5);
        std::filesystem::remove_all(root + "/usb");
        monitor.updateValues();
        if (monitor.getHealthInfo().chargerAcOnline || monitor.getHealthInfo().chargerUsbOnline) _exit(6);
        _exit(0);
    }, ::testing::ExitedWithCode(0), "");
}
