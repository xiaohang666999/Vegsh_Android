package com.vegsh.vpn.ui.settings

import android.app.Activity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.data.OpenSourceItem
import com.vegsh.vpn.data.OpenSourceRegistry
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.databinding.ItemOpenSourceBinding
import com.vegsh.vpn.databinding.SettingsSectionAboutBinding
import kotlinx.coroutines.launch

/** Version, project links, update check and open source credits. */
class AboutSection(
    private val binding: SettingsSectionAboutBinding,
    // Not binding.root.context: the update flow only shows its dialogs on an Activity.
    private val activity: Activity
) : SettingsSection {

    override fun bind(owner: LifecycleOwner) {
        binding.tvAboutVersion.text = "v${BuildConfig.VERSION_NAME}"
        binding.tvAboutRepoLink.text = UpdateChecker.GITHUB_REPO_URL

        val openRepo = {
            UpdateChecker.openUrl(activity, UpdateChecker.GITHUB_REPO_URL)
        }
        binding.tvAboutRepoLink.setOnClickListener { openRepo() }
        binding.btnOpenGithubRepo.setOnClickListener { openRepo() }
        binding.btnCheckUpdateAbout.setOnClickListener { checkForUpdates(owner) }

        binding.rvOpenSource.layoutManager = LinearLayoutManager(activity)
        binding.rvOpenSource.adapter = OpenSourceAdapter(OpenSourceRegistry.items) { url ->
            UpdateChecker.openUrl(activity, url)
        }
    }

    private fun checkForUpdates(owner: LifecycleOwner) {
        binding.btnCheckUpdateAbout.isEnabled = false
        binding.btnCheckUpdateAbout.text = "检查中…"
        binding.tvUpdateStatusAbout.visibility = View.VISIBLE
        binding.tvUpdateStatusAbout.text = "正在检查更新…"

        owner.lifecycleScope.launch {
            val res = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            binding.btnCheckUpdateAbout.isEnabled = true
            binding.btnCheckUpdateAbout.text = "检查更新"

            res.onSuccess { info ->
                binding.tvUpdateStatusAbout.text = if (info.hasUpdate) {
                    "发现新版本：v${info.latestVersion}（当前 v${info.currentVersion}）"
                } else {
                    "当前已是最新版本（v${info.currentVersion} / 远端 v${info.latestVersion}）"
                }
                UpdateChecker.showUpdateDialog(activity, info)
            }.onFailure { err ->
                val msg = err.message ?: "无法连接 GitHub"
                binding.tvUpdateStatusAbout.text = "检查更新失败：$msg"
                Toast.makeText(
                    activity,
                    "检查更新失败：$msg（可先开启代理后重试）",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private class OpenSourceAdapter(
        private val items: List<OpenSourceItem>,
        private val onClickUrl: (String) -> Unit
    ) : RecyclerView.Adapter<OpenSourceAdapter.VH>() {

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemOpenSourceBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.binding.tvOsName.text = item.name
            holder.binding.tvOsLicense.text = item.license
            holder.binding.tvOsRole.text = item.role
            holder.binding.tvOsUrl.text = item.url
            holder.itemView.setOnClickListener { onClickUrl(item.url) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemOpenSourceBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
