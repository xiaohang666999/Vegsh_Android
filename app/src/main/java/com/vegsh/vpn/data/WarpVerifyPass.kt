package com.vegsh.vpn.data

/** Where one node stands in the connectivity pass that follows a WARP refresh. */
enum class WarpVerifyStatus { Pending, Passed, Failed }

/**
 * Keeps a refreshed WARP list ordered while its connectivity pass walks it from
 * the first entry downwards. Nodes that pass head the list sorted by their
 * connectivity latency, untested nodes keep the refresh order in the middle and
 * failures or timeouts collect at the very bottom.
 */
internal class WarpVerifyPass(nodes: List<WarpEndpoint>) {
    private val passed = ArrayList<WarpEndpoint>()
    private val pending = ArrayDeque(nodes.map { it.copy(googleRttMs = 0L) })
    private val failed = ArrayList<WarpEndpoint>()
    private val statuses = HashMap<String, WarpVerifyStatus>()

    val total: Int get() = passed.size + pending.size + failed.size
    val tested: Int get() = passed.size + failed.size
    val passedCount: Int get() = passed.size
    val failedCount: Int get() = failed.size

    /** The node under test now, or null when the pass has no node left. */
    fun current(): WarpEndpoint? = pending.firstOrNull()

    fun snapshot(): List<WarpEndpoint> = buildList(total) {
        addAll(passed)
        addAll(pending)
        addAll(failed)
    }

    fun failedKeys(): Set<String> = statuses
        .filterValues { it == WarpVerifyStatus.Failed }
        .keys
        .toSet()

    fun statusOf(node: WarpEndpoint): WarpVerifyStatus =
        statuses[node.nodeKey] ?: WarpVerifyStatus.Pending

    /** Records a successful test of [node] and returns the node to test next. */
    fun pass(node: WarpEndpoint, rttMs: Long): WarpEndpoint? {
        if (!claim(node)) return current()
        statuses[node.nodeKey] = WarpVerifyStatus.Passed
        val slowerThanThis = passed.indexOfFirst { it.googleRttMs > rttMs }
        passed.add(if (slowerThanThis < 0) passed.size else slowerThanThis, node.copy(googleRttMs = rttMs))
        return current()
    }

    /** Records a failure or a timeout and returns the node to test next. */
    fun fail(node: WarpEndpoint): WarpEndpoint? {
        if (!claim(node)) return current()
        statuses[node.nodeKey] = WarpVerifyStatus.Failed
        failed.add(node)
        return current()
    }

    /**
     * Takes [node] out of the untested rungs and marks it answered. Returns false
     * for a node that already has a result, so a late reply cannot move it twice.
     */
    private fun claim(node: WarpEndpoint): Boolean {
        if (node.nodeKey in statuses) return false
        pending.removeAll { it.nodeKey == node.nodeKey }
        return true
    }
}
