package com.thunder.detector

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.Parcel
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch

class MainActivity : AppCompatActivity() {

    private val detector = ThunderDetector()
    private lateinit var outputView: TextView
    private lateinit var summaryView: TextView

    private var busyboxEnabled = false
    private var oplusEnabled = false
    private var isolatedReport = "IsolatedProcess: Pending"

    private val isolatedConn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            try {
                service?.transact(ThunderIsolatedService.TRANSACTION_RUN_ISOLATED_PROBE, data, reply, 0)
                reply.readException()
                val uid = reply.readInt()
                val suspicious = reply.readInt() == 1
                val nativeOut = reply.readString().orEmpty()
                isolatedReport = "Isolated UID=$uid · suspiciousMount=$suspicious · $nativeOut"
            } catch (t: Throwable) {
                isolatedReport = "IsolatedProcess error: ${t.message}"
            } finally {
                data.recycle()
                reply.recycle()
            }
            runScan()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            isolatedReport = "IsolatedProcess: Disconnected"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        val title = TextView(this).apply {
            text = "Thunder 1.29"
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
        }
        summaryView = TextView(this).apply {
            text = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ABI ${Build.SUPPORTED_ABIS.firstOrNull()}"
            textSize = 13f
        }

        val busyboxSwitch = MaterialSwitch(this).apply {
            text = "BusyBox Detection [May cause false positives]"
            isChecked = false
            setOnCheckedChangeListener { _, checked ->
                busyboxEnabled = checked
                runScan()
            }
        }
        val oplusSwitch = MaterialSwitch(this).apply {
            text = "Oplus Services Detection [May cause false positives]"
            isChecked = false
            setOnCheckedChangeListener { _, checked ->
                oplusEnabled = checked
                runScan()
            }
        }
        val scanBtn = MaterialButton(this).apply {
            text = "Scan Now"
            setOnClickListener { runScan() }
        }
        outputView = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setPadding(0, pad / 2, 0, pad)
        }

        val scroll = ScrollView(this).apply {
            addView(outputView)
        }

        root.addView(title)
        root.addView(summaryView)
        root.addView(busyboxSwitch)
        root.addView(oplusSwitch)
        root.addView(scanBtn)
        root.addView(scroll, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))

        setContentView(root)

        bindService(Intent(this, ThunderIsolatedService::class.java), isolatedConn, Context.BIND_AUTO_CREATE)
        runScan()
    }

    private fun runScan() {
        val sb = StringBuilder()
        sb.appendLine("=== NATIVE JNI + ASM ===")
        sb.appendLine(detector.nativeRunKernelProbe().replace(";", "\n"))
        sb.appendLine()
        sb.appendLine("=== ISOLATED PROCESS ===")
        sb.appendLine(isolatedReport)
        sb.appendLine()
        sb.appendLine("=== JAVA CHECKS ===")
        detector.runJavaChecks(this, busyboxEnabled, oplusEnabled).forEach {
            sb.appendLine("[${it.status}] ${it.id} (${it.method}): ${it.detail}")
        }
        sb.appendLine()
        sb.appendLine("=== SHIZUKU / FORKS ===")
        ShizukuBridge.runElevatedChecks(this).forEach {
            sb.appendLine("[${it.status}] ${it.id}: ${it.evidence}${it.reasonIfNotExecuted?.let { r -> " — $r" } ?: ""}")
        }
        outputView.text = sb.toString()
    }

    override fun onDestroy() {
        runCatching { unbindService(isolatedConn) }
        super.onDestroy()
    }
}
