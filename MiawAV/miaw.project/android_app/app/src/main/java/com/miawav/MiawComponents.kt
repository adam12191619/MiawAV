package com.miawav

import android.app.Service
import android.app.admin.DeviceAdminReceiver
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.IBinder

class MiawGuardService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null
}

class MiawFirewallVpnService : VpnService()

class MiawDeviceAdminReceiver : DeviceAdminReceiver()

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        // Placeholder auto-start saat HP menyala
    }
}
