package com.metopq.phonescope

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

/**
 * PhoneScope Companion v2.0.1 — Explicit-Consent Authorized Location Sharing UI.
 *
 * Strictly requires:
 *  1. Runtime ACCESS_FINE_LOCATION permission granted by the device owner.
 *  2. Explicit opt-in consent checkbox checked before sharing starts.
 *  3. Persistent foreground notification while sharing is active.
 *  4. Immediate one-tap STOP & REVOKE controls.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var serverUrlInput: EditText
    private lateinit var deviceIdInput: EditText
    private lateinit var deviceTokenInput: EditText
    private lateinit var consentCheckbox: CheckBox
    private lateinit var statusView: TextView
    private lateinit var telemetryView: TextView
    private lateinit var startButton: Button
    private lateinit var stopButton: Button

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val fineGranted = grants[Manifest.permission.ACCESS_FINE_LOCATION] == true
        if (fineGranted) {
            startLocationSession()
        } else {
            Toast.makeText(
                this,
                "Location permission denied. Sharing remains disabled.",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private val telemetryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != LocationSyncService.ACTION_TELEMETRY_UPDATE) return
            val active = intent.getBooleanExtra("active", false)
            val lat = intent.getDoubleExtra("lat", Double.NaN)
            val lon = intent.getDoubleExtra("lon", Double.NaN)
            val accuracy = intent.getFloatExtra("accuracy_m", -1f)
            val battery = intent.getIntExtra("battery_pct", -1)
            val network = intent.getStringExtra("network_status") ?: "unknown"
            val lastSync = intent.getStringExtra("last_sync") ?: "never"

            statusView.text = if (active) {
                "SESSION STATUS: ACTIVE (Explicit Consent Granted)"
            } else {
                "SESSION STATUS: STOPPED"
            }

            telemetryView.text = buildString {
                appendLine("Coordinates : ${if (lat.isNaN()) "Waiting for GPS..." else "%.6f, %.6f".format(lat, lon)}")
                appendLine("GPS Accuracy: ${if (accuracy >= 0f) "%.1f m".format(accuracy) else "N/A"}")
                appendLine("Battery     : ${if (battery >= 0) "$battery%" else "N/A"}")
                appendLine("Network     : $network")
                appendLine("Last Sync   : $lastSync")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = ScrollView(this)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }

        val title = TextView(this).apply {
            text = "PhoneScope Companion v2.0.1\nAuthorized Location Sharing"
            textSize = 20f
        }
        val notice = TextView(this).apply {
            text = "Location is ONLY shared when you explicitly start a session. " +
                "A visible notification remains on screen and you can stop or revoke at any time."
            textSize = 13f
            setPadding(0, 16, 0, 24)
        }

        serverUrlInput = EditText(this).apply {
            hint = "Server URL (e.g. https://phonescope.local:8080)"
            setText("https://127.0.0.1:8080")
        }
        deviceIdInput = EditText(this).apply {
            hint = "Authorized Device ID (e.g. DEV-001)"
        }
        deviceTokenInput = EditText(this).apply {
            hint = "Device Sync Token (from PhoneScope Dashboard)"
        }
        consentCheckbox = CheckBox(this).apply {
            text = "I explicitly authorize sharing my live GPS coordinates, accuracy, battery, and network status with this PhoneScope investigation server."
            isChecked = false
        }

        statusView = TextView(this).apply {
            text = "SESSION STATUS: STOPPED"
            textSize = 15f
            setPadding(0, 24, 0, 8)
        }
        telemetryView = TextView(this).apply {
            text = "Battery: ${readBatteryPct()}% | Network: ${readNetworkStatus()}\nGPS: Idle"
            textSize = 13f
            setPadding(0, 0, 0, 24)
        }

        startButton = Button(this).apply {
            text = "Start Authorized Sharing"
            setOnClickListener { onStartClicked() }
        }
        stopButton = Button(this).apply {
            text = "Stop Sharing Immediately"
            setOnClickListener { stopLocationSession() }
        }

        listOf(
            title, notice, serverUrlInput, deviceIdInput, deviceTokenInput,
            consentCheckbox, statusView, telemetryView, startButton, stopButton
        ).forEach { container.addView(it) }

        root.addView(container)
        setContentView(root)
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(LocationSyncService.ACTION_TELEMETRY_UPDATE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(telemetryReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(telemetryReceiver, filter)
        }
    }

    override fun onStop() {
        super.onStop()
        unregisterReceiver(telemetryReceiver)
    }

    private fun onStartClicked() {
        if (!consentCheckbox.isChecked) {
            Toast.makeText(this, "Explicit consent checkbox must be checked first.", Toast.LENGTH_LONG).show()
            return
        }
        if (deviceIdInput.text.isNullOrBlank() || deviceTokenInput.text.isNullOrBlank()) {
            Toast.makeText(this, "Enter Device ID and Device Sync Token from PhoneScope.", Toast.LENGTH_LONG).show()
            return
        }

        val required = mutableListOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            required.add(Manifest.permission.POST_NOTIFICATIONS)
        }

        val missing = required.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            permissionLauncher.launch(missing.toTypedArray())
        } else {
            startLocationSession()
        }
    }

    private fun startLocationSession() {
        val intent = Intent(this, LocationSyncService::class.java).apply {
            action = LocationSyncService.ACTION_START
            putExtra(LocationSyncService.EXTRA_SERVER_URL, serverUrlInput.text.toString().trim())
            putExtra(LocationSyncService.EXTRA_DEVICE_ID, deviceIdInput.text.toString().trim())
            putExtra(LocationSyncService.EXTRA_DEVICE_TOKEN, deviceTokenInput.text.toString().trim())
        }
        ContextCompat.startForegroundService(this, intent)
        statusView.text = "SESSION STATUS: STARTING..."
    }

    private fun stopLocationSession() {
        val intent = Intent(this, LocationSyncService::class.java).apply {
            action = LocationSyncService.ACTION_STOP
        }
        startService(intent)
        statusView.text = "SESSION STATUS: STOPPED"
    }

    private fun readBatteryPct(): Int {
        val bm = getSystemService(BATTERY_SERVICE) as BatteryManager
        return bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
    }

    private fun readNetworkStatus(): String {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return "offline"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "other"
        }
    }
}
