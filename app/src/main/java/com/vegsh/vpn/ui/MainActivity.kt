package com.vegsh.vpn.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.databinding.ActivityMainBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VegshVpnService
import com.vegsh.vpn.vpn.VpnRuntimeState

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    lateinit var prefsStore: PrefsStore
        private set

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVegshService()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        prefsStore = PrefsStore(this)
        requestNotificationPermissionIfNeeded()

        if (savedInstanceState == null) {
            switchFragment(HomeFragment(), "vegsh", "WireGuard / 链式代理")
        }

        binding.bottomNav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_home -> {
                    switchFragment(HomeFragment(), "vegsh", "WireGuard / 链式代理")
                    true
                }
                R.id.nav_warp -> {
                    switchFragment(WarpNodesFragment(), "WARP 节点扫描", "单 IP 唯一可用端口")
                    true
                }
                R.id.nav_vpngate -> {
                    switchFragment(VpnGateFragment(), "VPNGate 链式节点", "按国家/地区筛选 · 204 测速")
                    true
                }
                R.id.nav_apps -> {
                    switchFragment(PerAppFragment(), "分应用代理", "按应用控制直连或走 VPN")
                    true
                }
                R.id.nav_about -> {
                    switchFragment(AboutFragment(), "关于 vegsh", "开源项目与内置内核")
                    true
                }
                else -> false
            }
        }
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

    private fun switchFragment(fragment: Fragment, title: String, subtitle: String) {
        binding.toolbar.title = title
        binding.toolbar.subtitle = subtitle
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragmentContainer, fragment)
            .commit()
    }

    fun navigateToHome() {
        binding.bottomNav.selectedItemId = R.id.nav_home
    }

    fun connectVpnNow() {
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
        }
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
