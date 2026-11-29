package io.elftrace.app

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.ui.screens.*
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Screen
import java.io.File

class MainActivity : ComponentActivity() {

    private val viewModel: ELFTraceViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        installDecompilerBackend()
        setContent {
            val isDark by viewModel.isDarkMode.collectAsState()

            val view = LocalView.current
            if (!view.isInEditMode) {
                SideEffect {
                    val window = (view.context as Activity).window
                    val insetsController = WindowCompat.getInsetsController(window, view)
                    insetsController.isAppearanceLightStatusBars = !isDark
                    insetsController.isAppearanceLightNavigationBars = !isDark
                }
            }

            ELFTraceTheme(darkTheme = isDark) {
                val colors = LocalELFTraceColors.current
                val currentScreen by viewModel.currentScreen.collectAsState()
                val codeTab by viewModel.codeSubTab.collectAsState()
                val analysisTab by viewModel.analysisSubTab.collectAsState()
                val canGoBack by viewModel.canGoBack.collectAsState()
                // System back walks the in-session function history before it
                // leaves the app, so stepping into a caller is always reversible.
                BackHandler(enabled = canGoBack) { viewModel.goBack() }

                Scaffold(
                    modifier = Modifier.fillMaxSize(),
                    containerColor = colors.bg,
                    bottomBar = {
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .navigationBarsPadding()
                                .padding(horizontal = 12.dp, vertical = 6.dp),
                            shape = RoundedCornerShape(24.dp),
                            color = colors.surface,
                            border = BorderStroke(1.dp, colors.border),
                            shadowElevation = 3.dp
                        ) {
                            NavigationBar(
                                containerColor = Color.Transparent,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(68.dp)
                            ) {
                                NavigationBarItem(
                                    selected = currentScreen == Screen.Files,
                                    onClick = { viewModel.navigateTo(Screen.Files) },
                                    icon = { Icon(Icons.Default.Folder, contentDescription = "Files") },
                                    label = { Text("Files", fontSize = 11.sp, maxLines = 1, softWrap = false) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = colors.primary,
                                        selectedTextColor = colors.primary,
                                        unselectedIconColor = colors.textSecondary,
                                        unselectedTextColor = colors.textSecondary,
                                        indicatorColor = colors.primary.copy(alpha = 0.18f)
                                    )
                                )
                                NavigationBarItem(
                                    selected = currentScreen == Screen.Code,
                                    onClick = { viewModel.navigateTo(Screen.Code) },
                                    icon = { Icon(Icons.Default.Code, contentDescription = "Code") },
                                    label = { Text("Code", fontSize = 11.sp, maxLines = 1, softWrap = false) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = colors.primary,
                                        selectedTextColor = colors.primary,
                                        unselectedIconColor = colors.textSecondary,
                                        unselectedTextColor = colors.textSecondary,
                                        indicatorColor = colors.primary.copy(alpha = 0.18f)
                                    )
                                )
                                NavigationBarItem(
                                    selected = currentScreen == Screen.Analysis,
                                    onClick = { viewModel.navigateTo(Screen.Analysis) },
                                    icon = { Icon(Icons.Default.Search, contentDescription = "Analysis") },
                                    label = { Text("Analysis", fontSize = 11.sp, maxLines = 1, softWrap = false) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = colors.primary,
                                        selectedTextColor = colors.primary,
                                        unselectedIconColor = colors.textSecondary,
                                        unselectedTextColor = colors.textSecondary,
                                        indicatorColor = colors.primary.copy(alpha = 0.18f)
                                    )
                                )
                                NavigationBarItem(
                                    selected = currentScreen == Screen.Plugins,
                                    onClick = { viewModel.navigateTo(Screen.Plugins) },
                                    icon = { Icon(Icons.Default.Extension, contentDescription = "Plugins") },
                                    label = { Text("Plugins", fontSize = 11.sp, maxLines = 1, softWrap = false) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = colors.primary,
                                        selectedTextColor = colors.primary,
                                        unselectedIconColor = colors.textSecondary,
                                        unselectedTextColor = colors.textSecondary,
                                        indicatorColor = colors.primary.copy(alpha = 0.18f)
                                    )
                                )
                            }
                        }
                    }
                ) { innerPadding ->
                    Surface(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding),
                        color = colors.bg
                    ) {
                        when (currentScreen) {
                            Screen.Files -> HomeScreen(viewModel)

                            Screen.Code -> {
                                Column(modifier = Modifier.fillMaxSize()) {
                                    ELFTraceTopTabBar(
                                        selectedTabIndex = codeTab,
                                        tabs = listOf("Disasm", "Decompile", "Flowchart", "Hex"),
                                        onTabSelected = { viewModel.codeSubTab.value = it }
                                    )

                                    when (codeTab) {
                                        0 -> DisasmScreen(viewModel)
                                        1 -> DecompileScreen(viewModel)
                                        2 -> FlowchartScreen(viewModel)
                                        3 -> HexScreen(viewModel)
                                    }
                                }
                            }

                            Screen.Analysis -> {
                                Column(modifier = Modifier.fillMaxSize()) {
                                    ELFTraceTopTabBar(
                                        selectedTabIndex = analysisTab,
                                        tabs = listOf("Strings", "Emulate"),
                                        onTabSelected = { viewModel.analysisSubTab.value = it }
                                    )

                                    when (analysisTab) {
                                        0 -> StringsScreen(viewModel)
                                        else -> EmulateScreen(viewModel)
                                    }
                                }
                            }

                            Screen.Plugins -> PluginsScreen(viewModel)
                        }
                    }
                }
            }
        }
    }

    /**
     * The native decompiler backend needs two directories that only the app can
     * name: the processor spec (shipped as an asset, unpacked once) and a
     * writable scratch dir for the image it decompiles. Rust reads neither from
     * the environment on Android, so they are handed over here.
     */
    private fun installDecompilerBackend() {
        Thread {
            val specDir = java.io.File(filesDir, "sleigh")
            val names = runCatching { assets.list("sleigh")?.toList() ?: emptyList() }
                .getOrDefault(emptyList())
            // The backend needs every spec file, not just the .sla: with a
            // partial set it throws while opening the architecture.
            if (!names.all { java.io.File(specDir, it).isFile }) {
                runCatching {
                    specDir.mkdirs()
                    names.forEach { name ->
                        assets.open("sleigh/$name").use { input ->
                            java.io.File(specDir, name).outputStream().use { output ->
                                input.copyTo(output)
                            }
                        }
                    }
                }
            }
            val complete = names.isNotEmpty() &&
                names.all { java.io.File(specDir, it).isFile }
            JNIBridge.setBackendDirs(
                if (complete) specDir.absolutePath else null,
                cacheDir.absolutePath
            )
        }.start()
    }
}

/**
 * Standardized Floating Rounded-Card Top Navigation Container for ELFTrace.
 * Applies uniform horizontal insets, rounded corners, surface background, and clipped active indicator.
 */
@Composable
fun ELFTraceTopTabBar(
    selectedTabIndex: Int,
    tabs: List<String>,
    onTabSelected: (Int) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 6.dp),
        shape = RoundedCornerShape(16.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        shadowElevation = 2.dp
    ) {
        TabRow(
            selectedTabIndex = selectedTabIndex,
            containerColor = Color.Transparent,
            contentColor = colors.primary,
            indicator = { tabPositions ->
                if (selectedTabIndex < tabPositions.size) {
                    TabRowDefaults.SecondaryIndicator(
                        modifier = Modifier.tabIndicatorOffset(tabPositions[selectedTabIndex]),
                        color = colors.primary,
                        height = 3.dp
                    )
                }
            },
            divider = {}
        ) {
            tabs.forEachIndexed { index, title ->
                Tab(
                    selected = selectedTabIndex == index,
                    onClick = { onTabSelected(index) },
                    text = {
                        Text(
                            text = title,
                            fontWeight = if (selectedTabIndex == index) FontWeight.Bold else FontWeight.Medium,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                )
            }
        }
    }
}
