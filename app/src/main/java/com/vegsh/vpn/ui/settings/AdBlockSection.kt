package com.vegsh.vpn.ui.settings

import android.provider.Settings
import android.widget.Toast
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.AdBlockRules
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.databinding.SettingsSectionProtectionBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VegshVpnService
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

/** Ad and tracker blocking: switch, live status and rule updates. */
class AdBlockSection(
    private val binding: SettingsSectionProtectionBinding,
    private val store: PrefsStore
) : SettingsSection {

    private val context = binding.root.context
    private var rules: AdBlockRules.Info? = null
    private var blockedCount = 0L

    override fun bind(owner: LifecycleOwner) {
        binding.swAdBlock.isChecked = store.isAdBlockEnabled()
        binding.swAdBlock.setOnCheckedChangeListener { _, checked ->
            store.setAdBlockEnabled(checked)
            context.notifyRunningVpn(VegshVpnService.ACTION_SYNC_AD_BLOCK)
            render()
        }
        binding.tvAdBlockDetailsToggle.setOnClickListener {
            val show = !binding.layoutAdBlockDetails.isVisible
            binding.layoutAdBlockDetails.isVisible = show
            binding.tvAdBlockDetailsToggle.text = if (show) "规则详情 ▴" else "规则详情 ▾"
        }
        binding.btnUpdateAdRules.setOnClickListener { updateRules(owner) }
        render()

        val app = context.applicationContext
        owner.lifecycleScope.launch {
            // Also re-checks the private DNS warning after a trip to system settings.
            owner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                rules = withContext(Dispatchers.IO) {
                    runCatching { AdBlockRules.info(app) }.getOrNull()
                }
                VpnRuntimeState.snapshot
                    .map { (it.state == ConnectionState.CONNECTED) to it.dnsFilterAttached }
                    .distinctUntilChanged()
                    .collectLatest { (_, filtering) ->
                        // The counter only moves on a filtering tunnel.
                        do {
                            blockedCount = if (!filtering) 0L else withContext(Dispatchers.IO) {
                                NativeVpnCore.getStatsParsed(includeTraffic = false).adBlocked
                            }
                            render()
                            if (filtering) delay(2_000L)
                        } while (filtering)
                    }
            }
        }
    }

    private fun updateRules(owner: LifecycleOwner) {
        binding.btnUpdateAdRules.isEnabled = false
        binding.btnUpdateAdRules.text = "更新中…"
        val app = context.applicationContext
        owner.lifecycleScope.launch {
            // Notify inside the IO block so that leaving the page cannot skip it.
            val result = withContext(Dispatchers.IO) {
                AdBlockRules.update(app)
                    .onSuccess { app.notifyRunningVpn(VegshVpnService.ACTION_SYNC_AD_BLOCK) }
            }
            binding.btnUpdateAdRules.isEnabled = true
            binding.btnUpdateAdRules.text = "更新规则"
            result.onSuccess {
                rules = it
                render()
                Toast.makeText(context, "规则已更新：${number(it.count)} 条", Toast.LENGTH_SHORT).show()
            }.onFailure {
                Toast.makeText(context, "更新失败，继续使用现有规则：${it.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun render() {
        val enabled = store.isAdBlockEnabled()
        val snapshot = VpnRuntimeState.snapshot.value
        val connected = snapshot.state == ConnectionState.CONNECTED
        binding.tvAdBlockStatus.text = when {
            !enabled -> "已关闭 · 在 DNS 层拦截广告、统计和跟踪域名"
            connected && snapshot.dnsFilterAttached -> "拦截中 · 本次连接已拦截 ${number(blockedCount)} 次请求"
            connected -> "重新连接 VPN 后生效"
            else -> "规则已就绪，连接后自动生效"
        }
        binding.tvAdBlockWarning.isVisible = enabled && isPrivateDnsForced()
        binding.tvAdBlockDetails.text = rules?.let {
            "来源：anti-AD（MIT 许可）\n规则：${number(it.count)} 条域名（含其子域名）\n版本：${AdBlockRules.formatVersion(it.version)}\n" +
                "使用 DoH 或专用 DNS 的应用、与内容同域名的广告无法拦截。"
        } ?: "正在读取规则…"
    }

    // In strict mode Android sends lookups over TLS to the chosen provider, past the filter.
    private fun isPrivateDnsForced(): Boolean =
        Settings.Global.getString(context.contentResolver, "private_dns_mode") == "hostname"

    private fun number(value: Number): String = String.format(Locale.US, "%,d", value.toLong())
}
