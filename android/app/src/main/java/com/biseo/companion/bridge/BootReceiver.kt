package com.biseo.companion.bridge

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.biseo.companion.BiseoApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_LOCKED_BOOT_COMPLETED) {
            return
        }
        val app = context.applicationContext as? BiseoApp ?: return
        val settings = app.settingsRepository.current
        if (settings.startOnBoot && settings.bridgeEnabled && settings.serverUrl.isNotBlank()) {
            runCatching { BiseoBridgeService.start(context.applicationContext) }
        }
    }
}
