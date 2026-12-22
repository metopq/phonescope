package com.metopq.phonescope

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.location.Location
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.Looper
import androidx.core.app.NotificationCompat
import com.google.android.gms.location.FusedLocationProviderClient
import com.google.android.gms.location.LocationCallback
import com.google.android.gms.location.LocationRequest
import com.google.android.gms.location.LocationResult
import com.google.android.gms.location.LocationServices
import com.google.android.gms.location.Priority
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.time.Instant
import java.util.concurrent.TimeUnit

/**
 * Foreground GPS synchronization service for PhoneScope Companion v2.0.1.
 *
 * Always displays a persistent, non-hidden notification while active and immediately
 * halts all GPS collection and network transmission when stopped or revoked (HTTP 403).
 */
class LocationSyncService : Service() {

    companion object {
        const val ACTION_START = "com.metopq.phonescope.START_SHARING"
        const val ACTION_STOP = "com.metopq.phonescope.STOP_SHARING"
        const val ACTION_TELEMETRY_UPDATE = "com.metopq.phonescope.TELEMETRY_UPDATE"
        const val EXTRA_SERVER_URL = "server_url"
        const val EXTRA_DEVICE_ID = "device_id"
        const val EXTRA_DEVICE_TOKEN = "device_token"
        private const val CHANNEL_ID = "phonescope_location_sharing"
        private const val NOTIFICATION_ID = 2010
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    private lateinit var fusedClient: FusedLocationProviderClient
    private var locationCallback: LocationCallback? = null
    private var serverUrl: String = ""
    private var deviceId: String = ""
    private var deviceToken: String = ""

    override fun onCreate() {
        super.onCreate()
        fusedClient = LocationServices.getFusedLocationProviderClient(this)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                serverUrl = (intent.getStringExtra(EXTRA_SERVER_URL) ?: "").trimEnd('/')
                deviceId = intent.getStringExtra(EXTRA_DEVICE_ID) ?: ""
                deviceToken = intent.getStringExtra(EXTRA_DEVICE_TOKEN) ?: ""
                if (serverUrl.isBlank() || deviceId.isBlank() || deviceToken.isBlank()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForeground(NOTIFICATION_ID, buildNotification("Sharing authorized GPS with PhoneScope"))
                beginGpsUpdates()
            }
            ACTION_STOP -> {
                stopGpsUpdates()
                broadcastTelemetry(active = false, location = null, lastSync = "stopped")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    @SuppressLint("MissingPermission")
    private fun beginGpsUpdates() {
        stopGpsUpdates()
        val request = LocationRequest.Builder(Priority.PRIORITY_HIGH_ACCURACY, 15_000L)
            .setMinUpdateIntervalMillis(10_000L)
            .build()

        val callback = object : LocationCallback() {
            override fun onLocationResult(result: LocationResult) {
                val loc = result.lastLocation ?: return
                pushLocationToServer(loc)
            }
        }
        locationCallback = callback
        fusedClient.requestLocationUpdates(request, callback, Looper.getMainLooper())
    }

    private fun stopGpsUpdates() {
        locationCallback?.let { fusedClient.removeLocationUpdates(it) }
        locationCallback = null
    }

    private fun pushLocationToServer(location: Location) {
        val batteryPct = readBatteryPct()
        val networkStatus = readNetworkStatus()
        val recordedAt = Instant.now().toString()

        val payload = JSONObject().apply {
            put("device_id", deviceId)
            put("latitude", location.latitude)
            put("longitude", location.longitude)
            put("accuracy_m", location.accuracy.toDouble())
            put("speed_mps", if (location.hasSpeed()) location.speed.toDouble() else JSONObject.NULL)
            put("heading_deg", if (location.hasBearing()) location.bearing.toDouble() else JSONObject.NULL)
            put("altitude_m", if (location.hasAltitude()) location.altitude else JSONObject.NULL)
            put("battery_pct", batteryPct)
            put("network_type", networkStatus)
            put("recorded_at", recordedAt)
        }

        scope.launch {
            try {
                val body = payload.toString().toRequestBody("application/json; charset=utf-8".toMediaType())
                val req = Request.Builder()
                    .url("$serverUrl/api/v1/location/ingest")
                    .header("X-Device-Token", deviceToken)
                    .post(body)
                    .build()

                httpClient.newCall(req).execute().use { resp ->
                    if (resp.code == 403 || resp.code == 401) {
                        // Server revoked consent or invalidated token -> immediately halt sharing.
                        stopGpsUpdates()
                        broadcastTelemetry(active = false, location = location, lastSync = "revoked (${resp.code})")
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    } else if (resp.isSuccessful) {
                        broadcastTelemetry(active = true, location = location, lastSync = recordedAt)
                    } else {
                        broadcastTelemetry(active = true, location = location, lastSync = "HTTP ${resp.code}")
                    }
                }
            } catch (ex: Exception) {
                broadcastTelemetry(active = true, location = location, lastSync = "retry: ${ex.message}")
            }
        }
    }

    private fun broadcastTelemetry(active: Boolean, location: Location?, lastSync: String) {
        val update = Intent(ACTION_TELEMETRY_UPDATE).apply {
            setPackage(packageName)
            putExtra("active", active)
            if (location != null) {
                putExtra("lat", location.latitude)
                putExtra("lon", location.longitude)
                putExtra("accuracy_m", location.accuracy)
            }
            putExtra("battery_pct", readBatteryPct())
            putExtra("network_status", readNetworkStatus())
            putExtra("last_sync", lastSync)
        }
        sendBroadcast(update)
    }

    private fun readBatteryPct(): Int {
        val bm = getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        return bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
    }

    private fun readNetworkStatus(): String {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return "offline"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "other"
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "PhoneScope Authorized Location Sharing",
                NotificationManager.IMPORTANCE_LOW
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val stopIntent = Intent(this, LocationSyncService::class.java).apply { action = ACTION_STOP }
        val stopPending = PendingIntent.getService(
            this, 0, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("PhoneScope Location Sharing Active")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_mylocation)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_media_pause, "Stop Sharing", stopPending)
            .build()
    }

    override fun onDestroy() {
        stopGpsUpdates()
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
