package com.thunder.detector;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import dalvik.system.BaseDexClassLoader;
import java.io.File;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class ThunderDetector {
    static {
        System.loadLibrary("thunder_native");
    }

    public native String nativeRunKernelProbe();

    public static final class CheckOutcome {
        public final String id;
        public final String status; // CLEAN, DETECTED, ANOMALY, SKIPPED, ERROR
        public final String method;
        public final String detail;

        public CheckOutcome(String id, String status, String method, String detail) {
            this.id = id;
            this.status = status;
            this.method = method;
            this.detail = detail;
        }
    }

    public List<CheckOutcome> runJavaChecks(
            Context context,
            boolean enableBusyboxExperimental,
            boolean enableOplusExperimental) {
        List<CheckOutcome> out = new ArrayList<>();

        // 1. Build tags & verified boot property divergence
        String tags = Build.TAGS != null ? Build.TAGS : "";
        boolean testKeys = tags.contains("test-keys");
        out.add(new CheckOutcome(
            "build_test_keys",
            testKeys ? "ANOMALY" : "CLEAN",
            "Java Build.TAGS + Build.TYPE",
            "TAGS=" + tags + " TYPE=" + Build.TYPE
        ));

        // 2. Xposed / LSPosed DexPathList inspection
        boolean xposedFound = false;
        try {
            Class.forName("de.robv.android.xposed.XposedBridge", false, context.getClassLoader());
            xposedFound = true;
        } catch (ClassNotFoundException ignored) {}
        if (!xposedFound && context.getClassLoader() instanceof BaseDexClassLoader) {
            try {
                Field pathListField = BaseDexClassLoader.class.getDeclaredField("pathList");
                pathListField.setAccessible(true);
                Object pathList = pathListField.get(context.getClassLoader());
                if (pathList != null && pathList.toString().toLowerCase().contains("xposed")) {
                    xposedFound = true;
                }
            } catch (Throwable ignored) {}
        }
        out.add(new CheckOutcome(
            "lsposed_dex_classloader",
            xposedFound ? "DETECTED" : "CLEAN",
            "Java BaseDexClassLoader reflection",
            xposedFound ? "XposedBridge/LSPosed element in DexPathList" : "Clean BaseDexClassLoader"
        ));

        // 3. Known root manager package check
        List<String> rootPkgs = Arrays.asList(
            "com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch",
            "org.lsposed.manager", "io.github.vvb2060.magisk"
        );
        PackageManager pm = context.getPackageManager();
        String foundPkg = null;
        for (String pkg : rootPkgs) {
            try {
                pm.getPackageInfo(pkg, 0);
                foundPkg = pkg;
                break;
            } catch (PackageManager.NameNotFoundException ignored) {}
        }
        out.add(new CheckOutcome(
            "div_pm_hidden_apps",
            foundPkg != null ? "DETECTED" : "CLEAN",
            "Java PackageManager.getPackageInfo",
            foundPkg != null ? "Installed: " + foundPkg : "No known root managers visible"
        ));

        // 4. Experimental: BusyBox Detection [May cause false positives]
        if (enableBusyboxExperimental) {
            boolean busybox = new File("/system/xbin/busybox").exists()
                || new File("/sbin/busybox").exists()
                || new File("/data/local/tmp/busybox").exists();
            out.add(new CheckOutcome(
                "exp_busybox_detection",
                busybox ? "DETECTED" : "CLEAN",
                "File.exists() BusyBox sweep",
                busybox ? "BusyBox binary present" : "No BusyBox binaries found"
            ));
        } else {
            out.add(new CheckOutcome(
                "exp_busybox_detection",
                "SKIPPED",
                "Disabled in Settings -> Experimental",
                "Turned off by user (may cause false positives)"
            ));
        }

        // 5. Experimental: Oplus Services Detection [May cause false positives]
        if (enableOplusExperimental) {
            boolean oplus = new File("/odm/etc/oplus").exists()
                || (Build.BRAND != null && Build.BRAND.toLowerCase().contains("oneplus"));
            out.add(new CheckOutcome(
                "exp_oplus_services",
                oplus ? "ANOMALY" : "CLEAN",
                "Oplus /odm/etc/oplus & service check",
                oplus ? "Oplus services active on device" : "No Oplus services found"
            ));
        } else {
            out.add(new CheckOutcome(
                "exp_oplus_services",
                "SKIPPED",
                "Disabled in Settings -> Experimental",
                "Turned off by user (may cause false positives)"
            ));
        }

        // 6. ADB status informational check
        int adb = Settings.Global.getInt(context.getContentResolver(), Settings.Global.ADB_ENABLED, 0);
        out.add(new CheckOutcome(
            "adb_usb_debug_state",
            adb == 1 ? "ANOMALY" : "CLEAN",
            "Settings.Global.ADB_ENABLED",
            adb == 1 ? "ADB enabled" : "ADB disabled"
        ));

        return out;
    }
}
