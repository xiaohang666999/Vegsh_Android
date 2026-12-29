package com.vegsh.vpn.ui.settings

import android.view.inputmethod.InputMethodManager
import android.widget.Toast
import androidx.lifecycle.LifecycleOwner
import com.vegsh.vpn.data.DEFAULT_CONNECTIVITY_URL
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.databinding.SettingsSectionConnectivityBinding

/**
 * The switch that tests the connectivity of a refreshed WARP list node by node,
 * and the test URL. The home page status dot uses the same URL and ignores the
 * switch.
 */
class ConnectivitySection(
    private val binding: SettingsSectionConnectivityBinding,
    private val store: PrefsStore
) : SettingsSection {

    override fun bind(owner: LifecycleOwner) {
        val context = binding.root.context
        val urlField = binding.etConnectivityUrl
        binding.swConnectivityCheck.isChecked = store.isConnectivityCheckEnabled()
        urlField.setText(store.getConnectivityUrl())
        fun finishEditing() {
            urlField.clearFocus()
            context.getSystemService(InputMethodManager::class.java)
                ?.hideSoftInputFromWindow(urlField.windowToken, 0)
        }
        binding.swConnectivityCheck.setOnCheckedChangeListener { _, checked ->
            store.setConnectivityCheckEnabled(checked)
        }
        binding.btnApplyConnectivityUrl.setOnClickListener {
            val applied = store.applyConnectivityUrl(urlField.text.toString())
            if (applied == null) {
                urlField.requestFocus()
                urlField.error = "请输入有效的 HTTP 或 HTTPS 网址"
                return@setOnClickListener
            }
            urlField.error = null
            urlField.setText(applied)
            finishEditing()
            Toast.makeText(context, "已应用连通性测试网址", Toast.LENGTH_SHORT).show()
        }
        binding.btnResetConnectivityUrl.setOnClickListener {
            // Reset only the draft. Do not write preferences or notify the VPN.
            urlField.error = null
            urlField.setText(DEFAULT_CONNECTIVITY_URL)
            urlField.setSelection(0)
        }
    }
}
