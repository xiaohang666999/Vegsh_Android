package com.vegsh.vpn.data

import com.vegsh.vpn.vpn.ConnectionState
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal fun ConnectionState.allowsWarpRefresh(automatic: Boolean): Boolean = when (this) {
    ConnectionState.DISCONNECTED, ConnectionState.ERROR -> true
    ConnectionState.CONNECTED -> !automatic
    ConnectionState.CONNECTING, ConnectionState.STOPPING -> false
}

/**
 * Owns the single native scanner. A canceled Job or a stopped UI does not mean
 * a blocking JNI call has returned. The lock covers the call and its cancellation
 * callback, not account registration or UI work. Only suspend while waiting.
 */
internal class WarpScanRunner {
    private val lock = Mutex()
    private var sequence = 0L
    private var lastExitNanos: Long? = null

    suspend fun <T> run(
        poll: () -> Unit,
        cancelNative: (Long) -> Unit,
        pollDelayMs: () -> Long = { 200L },
        scan: (Long) -> T
    ): T = lock.withLock {
        // An already canceled registration must not start after awaitIdle().
        currentCoroutineContext().ensureActive()
        val scanId = ++sequence
        coroutineScope {
            val owner = this
            val poller = launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    while (isActive) {
                        delay(pollDelayMs())
                        poll()
                    }
                } finally {
                    if (!owner.isActive) cancelNative(scanId)
                }
            }
            try {
                ensureActive()
                scan(scanId)
            } finally {
                lastExitNanos = System.nanoTime()
                poller.cancel()
            }
        }
    }

    suspend fun awaitIdle(reusePeer: Boolean = true) {
        lock.withLock {
            currentCoroutineContext().ensureActive()
            // The peer can reject a second initiation within 20 ms of the
            // scanner's last one. Only wait out the remaining gap after exit.
            val last = lastExitNanos
            if (reusePeer && last != null) {
                val elapsedMs = (System.nanoTime() - last) / 1_000_000L
                if (elapsedMs < 25L) delay(25L - elapsedMs)
            }
        }
    }
}

/** Per-scan cursor, used only by the IO poller. Native rows are unique and
 * sorted by (RTT, IP, port, transport). Adding a region never changes that key. */
internal class WarpScanUpdates {
    private var previous: WarpScanProgress? = null
    private var polls = 0
    val revision: Long get() = previous?.revision ?: 0L

    fun delayMs(): Long = when {
        (previous?.found ?: 0L) > 200L -> 500L
        (previous?.found ?: 0L) > 0L -> 300L
        polls < 5 -> 70L
        else -> 150L
    }

    fun accept(delta: WarpScanProgress): WarpScanProgress? {
        polls++
        if (!delta.scanning || delta.revision < revision) return null
        val old = previous
        if (old != null && delta.revision == old.revision && delta.scanned == old.scanned && delta.phase == old.phase) {
            return null
        }
        val rows = merge(old?.nodes.orEmpty(), delta.nodes.orEmpty())
        // Never expose a partial snapshot if the JNI payload was inconsistent.
        // Reset just this cursor: the next poll will fetch a complete snapshot.
        if (rows.size.toLong() != delta.found) {
            previous = null
            return null
        }
        return delta.copy(nodes = rows).also { previous = it }
    }

    private fun merge(old: List<WarpEndpoint>, changed: List<WarpEndpoint>): List<WarpEndpoint> {
        if (changed.isEmpty()) return old
        if (old.isEmpty()) return changed
        val rows = ArrayList<WarpEndpoint>(old.size + changed.size)
        var i = 0
        for (node in changed) {
            while (i < old.size) {
                val existing = old[i]
                if (compareWarpNodes(existing, node) >= 0) break
                rows.add(existing)
                i++
            }
            if (i < old.size && old[i].nodeKey == node.nodeKey) i++
            rows.add(node)
        }
        while (i < old.size) rows.add(old[i++])
        return rows
    }
}

internal fun compareWarpNodes(a: WarpEndpoint, b: WarpEndpoint): Int {
    if (a.rttMs != b.rttMs) return a.rttMs.compareTo(b.rttMs)
    if (a.ip != b.ip) return a.ip.compareTo(b.ip)
    if (a.port != b.port) return a.port.compareTo(b.port)
    return a.transport.compareTo(b.transport)
}
