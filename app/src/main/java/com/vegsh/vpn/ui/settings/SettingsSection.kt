package com.vegsh.vpn.ui.settings

import android.content.Context
import android.content.Intent
import androidx.lifecycle.LifecycleOwner
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VegshVpnService
import com.vegsh.vpn.vpn.VpnRuntimeState

/**
 * One category of the settings page: a `settings_section_*.xml` layout plus a
 * class that binds it. See docs/SETTINGS_UI.md for adding one.
 */
interface SettingsSection {
    /** Called once the views exist. Collectors must use [owner] so they stop with the page. */
    fun bind(owner: LifecycleOwner)
}

/** Asks a connected VPN to pick up a changed setting; does nothing otherwise. */
internal fun Context.notifyRunningVpn(action: String) {
    if (VpnRuntimeState.snapshot.value.state != ConnectionState.CONNECTED) return
    runCatching { startService(Intent(this, VegshVpnService::class.java).setAction(action)) }
}
