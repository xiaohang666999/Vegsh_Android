package com.vegsh.vpn.ui

import android.view.View
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

/** Shows [notice] while a saved option waits for the next connection. */
internal fun LifecycleOwner.bindReconnectNotice(notice: View, store: PrefsStore) {
    lifecycleScope.launch {
        repeatOnLifecycle(Lifecycle.State.STARTED) {
            // The snapshot also carries traffic counters, which change every second.
            val tunnel = VpnRuntimeState.snapshot.distinctUntilChanged { old, new ->
                old.state == new.state && old.settings === new.settings
            }
            combine(tunnel, store.tunnelSettingsChanges()) { snapshot, saved -> snapshot.needsReconnect(saved) }
                .collect { notice.isVisible = it }
        }
    }
}
