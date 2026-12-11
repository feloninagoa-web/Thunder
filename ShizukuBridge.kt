package com.thunder.detector

import android.content.Context
import android.content.pm.PackageManager
import android.os.IBinder
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader

data class ShizukuProbeResult(
    val id: String,
    val status: String, // CLEAN, DETECTED, SKIPPED, ERROR
    val evidence: String,
    val reasonIfNotExecuted: String? = null
)

object ShizukuBridge {
    private val FORK_PACKAGES = listOf(
        "moe.shizuku.privileged.api" to "Shizuku",
        "moe.shizuku.next" to "ShizukuNext",
        "dev.rikka.shizuku.next" to "ShizukuNext",
        "io.github.shizukuplus" to "Shizuku+",
        "com.shizuku.plus" to "Shizuku+"
    )

    fun detectInstalledFork(context: Context): String? {
        val pm = context.packageManager
        for ((pkg, label) in FORK_PACKAGES) {
            val found = runCatching { pm.getPackageInfo(pkg, 0); true }.getOrDefault(false)
            if (found) return label
        }
        return null
    }

    /**
     * Works even when the official Shizuku API library/provider is NOT installed,
     * by probing raw ServiceManager descriptors used by ShizukuNext & Shizuku+.
     */
    fun findRawBinderFallback(): IBinder? {
        return runCatching {
            val sm = Class.forName("android.os.ServiceManager")
            val checkService = sm.getMethod("checkService", String::class.java)
            val candidates = listOf("shizuku", "shizuku_next", "shizuku_plus")
            candidates.firstNotNullOfOrNull { name -> checkService.invoke(null, name) as? IBinder }
        }.getOrNull()
    }

    fun isAvailable(): Boolean =
        runCatching { Shizuku.pingBinder() }.getOrDefault(false) || findRawBinderFallback() != null

    fun hasPermission(): Boolean =
        runCatching { Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED }
            .getOrDefault(false)

    fun runElevatedChecks(context: Context): List<ShizukuProbeResult> {
        val forkName = detectInstalledFork(context)
        if (!isAvailable()) {
            return listOf(
                ShizukuProbeResult(
                    id = "shizuku_data_adb_scan",
                    status = "SKIPPED",
                    evidence = "Neither Shizuku nor ShizukuNext/Shizuku+ binder is active",
                    reasonIfNotExecuted = "Install or start Shizuku, ShizukuNext, or Shizuku+ to unlock /data/adb and dmesg checks."
                )
            )
        }
        if (!hasPermission()) {
            return listOf(
                ShizukuProbeResult(
                    id = "shizuku_data_adb_scan",
                    status = "SKIPPED",
                    evidence = "${forkName ?: "Shizuku"} found, waiting for permission",
                    reasonIfNotExecuted = "Allow Thunder inside ${forkName ?: "Shizuku"} to run shell-level checks."
                )
            )
        }

        val results = mutableListOf<ShizukuProbeResult>()
        val serverUid = runCatching { Shizuku.getUid() }.getOrDefault(2000)
        results += ShizukuProbeResult(
            id = "shizuku_uid0_root_leak",
            status = if (serverUid == 0) "DETECTED" else "CLEAN",
            evidence = "${forkName ?: "Shizuku"} running as UID $serverUid"
        )
        results += execShizukuCommand("shizuku_data_adb_scan", arrayOf("sh", "-c", "ls -la /data/adb 2>&1")) { out ->
            val hit = out.contains("ksu") || out.contains("magisk") || out.contains("ap")
            if (hit) "DETECTED" to out.take(180) else "CLEAN" to "No root directories in /data/adb"
        }
        results += execShizukuCommand("shizuku_dmesg_kernel", arrayOf("sh", "-c", "dmesg | grep -iE 'kernelsu|apatch|susfs' | head -n 5")) { out ->
            if (out.isNotBlank()) "DETECTED" to out.trim() else "CLEAN" to "No KernelSU/APatch dmesg signatures"
        }
        return results
    }

    private fun execShizukuCommand(
        id: String,
        cmd: Array<String>,
        evaluator: (String) -> Pair<String, String>
    ): ShizukuProbeResult {
        return try {
            val process = Shizuku.newProcess(cmd, null, null)
            val output = BufferedReader(InputStreamReader(process.inputStream)).readText()
            process.waitFor()
            val (status, evidence) = evaluator(output)
            ShizukuProbeResult(id = id, status = status, evidence = evidence)
        } catch (t: Throwable) {
            ShizukuProbeResult(
                id = id,
                status = "ERROR",
                evidence = t.javaClass.simpleName,
                reasonIfNotExecuted = t.message
            )
        }
    }
}
