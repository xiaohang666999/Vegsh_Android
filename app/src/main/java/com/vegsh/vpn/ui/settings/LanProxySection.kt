package com.vegsh.vpn.ui.settings

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.view.View
import android.widget.Toast
import androidx.lifecycle.LifecycleOwner
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.databinding.SettingsSectionSharingBinding
import com.vegsh.vpn.vpn.VegshVpnService
import java.net.Inet4Address
import java.net.NetworkInterface

/** Shares the tunnel with the local network as an HTTP / SOCKS5 proxy. */
class LanProxySection(
    private val binding: SettingsSectionSharingBinding,
    private val store: PrefsStore
) : SettingsSection {

    private val context = binding.root.context

    override fun bind(owner: LifecycleOwner) {
        val initialLanEnabled = store.isLanProxyEnabled()
        val initialPort = store.getLanProxyPort()
        binding.swLanProxy.isChecked = initialLanEnabled
        binding.etLanProxyPort.setText(initialPort.toString())
        refresh(initialLanEnabled, initialPort)

        binding.swLanProxy.setOnCheckedChangeListener { _, checked ->
            store.setLanProxyEnabled(checked)
            refresh(checked, store.getLanProxyPort())
            context.notifyRunningVpn(VegshVpnService.ACTION_SYNC_LAN_PROXY)
        }

        binding.btnApplyLanPort.setOnClickListener {
            val parsed = binding.etLanProxyPort.text?.toString()?.trim()?.toIntOrNull()
            if (parsed == null || parsed !in 1024..65535) {
                Toast.makeText(context, "端口范围 1024-65535", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            store.setLanProxyPort(parsed)
            refresh(binding.swLanProxy.isChecked, parsed)
            context.notifyRunningVpn(VegshVpnService.ACTION_SYNC_LAN_PROXY)
            Toast.makeText(context, "已保存端口 $parsed", Toast.LENGTH_SHORT).show()
        }

        binding.tvLanProxyAddress.setOnClickListener {
            val addr = binding.tvLanProxyAddress.text?.toString().orEmpty()
            if (addr.isNotBlank()) {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Vegsh LAN Proxy", addr))
                Toast.makeText(context, "已复制 $addr", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun refresh(enabled: Boolean, port: Int) {
        binding.layoutLanProxyDetails.visibility = if (enabled) View.VISIBLE else View.GONE
        val ip = detectLanIpv4()
        binding.tvLanProxyAddress.text = "$ip:$port"
    }

    private fun detectLanIpv4(): String {
        return try {
            val candidates = mutableListOf<Pair<String, String>>()
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback || nif.isVirtual) continue
                val name = nif.name.lowercase()
                if (name.startsWith("tun") || name.startsWith("rmnet") || name.startsWith("ccmni")) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.")) {
                            candidates.add(name to ip)
                        }
                    }
                }
            }
            candidates.firstOrNull { it.first.startsWith("wlan") || it.first.startsWith("ap") || it.first.startsWith("eth") }?.second
                ?: candidates.firstOrNull()?.second
                ?: "0.0.0.0"
        } catch (_: Throwable) {
            "0.0.0.0"
        }
    }
}
