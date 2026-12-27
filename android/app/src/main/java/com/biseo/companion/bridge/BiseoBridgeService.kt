package com.biseo.companion.bridge

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.biseo.companion.BiseoApp
import com.biseo.companion.R
import com.biseo.companion.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

class BiseoBridgeService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onCreate() {
        super.onCreate()
        val app = application as BiseoApp
        startForegroundCompat(buildNotification(app.bridgeCoordinator.state.value))
        app.deviceStateMonitor.start()
        app.bridgeCoordinator.start()

        serviceScope.launch {
            app.bridgeCoordinator.state.collectLatest { runtimeState ->
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIFICATION_ID, buildNotification(runtimeState))
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = application as BiseoApp
        when (intent?.action) {
            ACTION_STOP -> {
                app.bridgeCoordinator.stop()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_RECONNECT -> {
                app.bridgeCoordinator.reconnectNow()
            }

            else -> {
                app.deviceStateMonitor.start()
                app.bridgeCoordinator.start()
            }
        }
        return START_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        stopSelf()
    }

    override fun onDestroy() {
        val app = application as BiseoApp
        app.bridgeCoordinator.stop()
        app.deviceStateMonitor.stop()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(state: BridgeRuntimeState): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val statusText = when (state.status) {
            ConnectionStatus.CONNECTED -> "연결됨 (세션 ${state.sessionId.take(10)})"
            ConnectionStatus.CONNECTING -> "Biseo 데몬 연결 중…"
            ConnectionStatus.RECONNECTING -> "재연결 대기 중 (#${state.reconnectAttempt})"
            ConnectionStatus.ERROR -> "연결 오류: ${state.lastError.take(50)}"
            ConnectionStatus.STOPPED -> "중지됨"
        }

        return NotificationCompat.Builder(this, BiseoApp.BRIDGE_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_biseo_status)
            .setContentTitle("Biseo 브리지")
            .setContentText(statusText)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(contentPending)
            .build()
    }

    companion object {
        const val NOTIFICATION_ID = 1001
        const val ACTION_START = "com.biseo.companion.action.START"
        const val ACTION_STOP = "com.biseo.companion.action.STOP"
        const val ACTION_RECONNECT = "com.biseo.companion.action.RECONNECT"

        fun start(context: Context) {
            val intent = Intent(context, BiseoBridgeService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        fun reconnect(context: Context) {
            val intent = Intent(context, BiseoBridgeService::class.java).setAction(ACTION_RECONNECT)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, BiseoBridgeService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}
