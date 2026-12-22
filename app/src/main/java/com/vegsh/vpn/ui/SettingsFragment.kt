package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.databinding.FragmentSettingsBinding
import com.vegsh.vpn.ui.settings.AboutSection
import com.vegsh.vpn.ui.settings.AdBlockSection
import com.vegsh.vpn.ui.settings.ConnectivitySection
import com.vegsh.vpn.ui.settings.GeoRouteSection
import com.vegsh.vpn.ui.settings.LanProxySection

/** The settings tab only composes its categories; each one binds itself. */
class SettingsFragment : Fragment() {

    private var binding: FragmentSettingsBinding? = null

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View = FragmentSettingsBinding.inflate(inflater, container, false).also { binding = it }.root

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val views = binding ?: return
        val store = PrefsStore(requireContext())
        // Same order as the includes in fragment_settings.xml.
        listOf(
            ConnectivitySection(views.sectionConnectivity, store),
            AdBlockSection(views.sectionProtection, store),
            GeoRouteSection(views.sectionProtection, store, childFragmentManager),
            LanProxySection(views.sectionSharing, store),
            AboutSection(views.sectionAbout, requireActivity())
        ).forEach { it.bind(viewLifecycleOwner) }
    }

    override fun onDestroyView() {
        binding = null
        super.onDestroyView()
    }
}
