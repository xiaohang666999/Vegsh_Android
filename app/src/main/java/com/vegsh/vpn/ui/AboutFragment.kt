package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.data.OpenSourceItem
import com.vegsh.vpn.data.OpenSourceRegistry
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.databinding.FragmentAboutBinding
import com.vegsh.vpn.databinding.ItemOpenSourceBinding
import kotlinx.coroutines.launch

class AboutFragment : Fragment() {

    private var _binding: FragmentAboutBinding? = null
    private val binding get() = _binding!!
    private lateinit var store: PrefsStore
    private var isCheckingUpdate: Boolean = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentAboutBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())

        binding.swGoogleConnectivityCheck.isChecked = store.isGoogleConnectivityCheckEnabled()
        binding.swGoogleConnectivityCheck.setOnCheckedChangeListener { _, checked ->
            store.setGoogleConnectivityCheckEnabled(checked)
        }

        binding.tvAboutVersion.text = "v${BuildConfig.VERSION_NAME}"
        binding.tvAboutRepoLink.text = UpdateChecker.GITHUB_REPO_URL

        val openRepo = {
            UpdateChecker.openUrl(requireContext(), UpdateChecker.GITHUB_REPO_URL)
        }
        binding.tvAboutRepoLink.setOnClickListener { openRepo() }
        binding.btnOpenGithubRepo.setOnClickListener { openRepo() }
        binding.btnCheckUpdateAbout.setOnClickListener { checkForUpdates() }

        binding.rvOpenSource.layoutManager = LinearLayoutManager(requireContext())
        binding.rvOpenSource.adapter = OpenSourceAdapter(OpenSourceRegistry.items) { url ->
            UpdateChecker.openUrl(requireContext(), url)
        }
    }

    private fun checkForUpdates() {
        if (isCheckingUpdate) return
        isCheckingUpdate = true
        binding.btnCheckUpdateAbout.isEnabled = false
        binding.btnCheckUpdateAbout.text = "检查中…"
        binding.tvUpdateStatusAbout.visibility = View.VISIBLE
        binding.tvUpdateStatusAbout.text = "正在检查更新…"

        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            isCheckingUpdate = false
            if (_binding == null) return@launch
            binding.btnCheckUpdateAbout.isEnabled = true
            binding.btnCheckUpdateAbout.text = "检查更新"

            res.onSuccess { info ->
                binding.tvUpdateStatusAbout.text = if (info.hasUpdate) {
                    "发现新版本：v${info.latestVersion}（当前 v${info.currentVersion}）"
                } else {
                    "当前已是最新版本（v${info.currentVersion} / 远端 v${info.latestVersion}）"
                }
                UpdateChecker.showUpdateDialog(requireContext(), info)
            }.onFailure { err ->
                val msg = err.message ?: "无法连接 GitHub"
                binding.tvUpdateStatusAbout.text = "检查更新失败：$msg"
                Toast.makeText(
                    requireContext(),
                    "检查更新失败：$msg（可先开启代理后重试）",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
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
