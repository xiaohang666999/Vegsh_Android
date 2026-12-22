package com.vegsh.vpn.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.usesWarpNodes
import com.vegsh.vpn.databinding.ActivityMainBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.ConnectivityDot
import com.vegsh.vpn.vpn.VegshVpnService
import com.vegsh.vpn.vpn.VpnRuntimeState
import com.vegsh.vpn.vpn.connectivityDot
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    lateinit var prefsStore: PrefsStore
        private set

    private var waitingForFreshWarp = false
    private var isHomeShown = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVegshService()
        } else {
            waitingForFreshWarp = false
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    var pendingAutoRefreshProton: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        prefsStore = PrefsStore(this)
        waitingForFreshWarp = savedInstanceState?.getBoolean(VegshVpnService.EXTRA_FRESH_WARP) == true
        WarpScanCoordinator.onAppLaunch(prefsStore, restoring = savedInstanceState != null)
        requestNotificationPermissionIfNeeded()

        if (savedInstanceState == null) {
            switchFragment(HomeFragment(), "Vegsh", null)
        } else {
            isHomeShown = supportFragmentManager.findFragmentById(R.id.fragmentContainer) is HomeFragment
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                VpnRuntimeState.snapshot.collect { renderConnectivityDot() }
            }
        }

        binding.bottomNav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_home -> {
                    switchFragment(HomeFragment(), "Vegsh", null)
                    true
                }
                R.id.nav_warp -> {
                    val title = if (prefsStore.getWarpProtocol() == WarpTransportProtocol.MASQUE) "MASQUE 节点" else "WARP 节点"
                    switchFragment(WarpNodesFragment(), title, null)
                    true
                }
                R.id.nav_vpngate -> {
                    switchFragment(VpnGateFragment(), "出口连接", null)
                    true
                }
                R.id.nav_apps -> {
                    switchFragment(PerAppFragment(), "分应用代理", null)
                    true
                }
                R.id.nav_about -> {
                    switchFragment(SettingsFragment(), "设置", null)
                    true
                }
                else -> false
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == Intent.ACTION_MAIN && intent.hasCategory(Intent.CATEGORY_LAUNCHER)) {
            WarpScanCoordinator.onAppLaunch(prefsStore, restoring = false)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean(VegshVpnService.EXTRA_FRESH_WARP, waitingForFreshWarp)
        super.onSaveInstanceState(outState)
    }

    override fun onStart() {
        super.onStart()
        VpnRuntimeState.isUiInForeground = true
    }

    override fun onResume() {
        super.onResume()
        UpdateChecker.tryResumePendingInstall(this)
    }

    override fun onStop() {
        VpnRuntimeState.isUiInForeground = false
        super.onStop()
    }

    private fun switchFragment(fragment: Fragment, title: String, subtitle: String?) {
        binding.toolbar.title = title
        binding.toolbar.subtitle = subtitle
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragmentContainer, fragment)
            .commit()
        isHomeShown = fragment is HomeFragment
        renderConnectivityDot()
    }

    // Top right of the home page: green reachable, red failing, gray offline.
    private fun renderConnectivityDot() {
        val dot = binding.dotConnectivity
        dot.isVisible = isHomeShown
        if (!isHomeShown) return
        val snapshot = VpnRuntimeState.snapshot.value
        val (color, description) = when (connectivityDot(snapshot)) {
            ConnectivityDot.GREEN -> R.color.accent_primary to "连通状态：已连通"
            ConnectivityDot.RED -> R.color.accent_danger to "连通状态：无法连通"
            ConnectivityDot.GRAY -> R.color.text_muted to
                if (snapshot.state == ConnectionState.CONNECTED) "连通状态：检测中" else "连通状态：未连接"
        }
        dot.backgroundTintList = ColorStateList.valueOf(ContextCompat.getColor(this, color))
        dot.contentDescription = description
    }

    fun navigateToHome() {
        binding.bottomNav.selectedItemId = R.id.nav_home
    }

    fun navigateToExitConnections(autoRefreshProton: Boolean = false) {
        pendingAutoRefreshProton = autoRefreshProton
        if (binding.bottomNav.selectedItemId == R.id.nav_vpngate) {
            val current = supportFragmentManager.findFragmentById(R.id.fragmentContainer) as? VpnGateFragment
            if (autoRefreshProton && current != null) {
                pendingAutoRefreshProton = false
                current.triggerProtonRefreshAndExpand()
            }
        } else {
            binding.bottomNav.selectedItemId = R.id.nav_vpngate
        }
    }

    fun connectVpnNow() {
        // The permission dialog may outlive the entire scan, including an empty result.
        waitingForFreshWarp = prefsStore.getProxyMode().usesWarpNodes() &&
            WarpScanCoordinator.state.value.isScanning
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVegshService()
        }
    }

    fun toggleVpnConnection() {
        val current = VpnRuntimeState.snapshot.value.state
        if (current == ConnectionState.CONNECTED ||
            current == ConnectionState.CONNECTING ||
            current == ConnectionState.STOPPING
        ) {
            stopVegshService()
            return
        }
        connectVpnNow()
    }

    private fun startVegshService() {
        val intent = Intent(this, VegshVpnService::class.java).apply {
            action = VegshVpnService.ACTION_START
            putExtra(VegshVpnService.EXTRA_FRESH_WARP, waitingForFreshWarp)
        }
        waitingForFreshWarp = false
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVegshService() {
        val intent = Intent(this, VegshVpnService::class.java).apply {
            action = VegshVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
