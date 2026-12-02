package io.elftrace.app

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.ui.rememberWindowLayout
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
            val layout = rememberWindowLayout()

            val view = LocalView.current
            if (!view.isInEditMode) {
                SideEffect {
                    val window = (view.context as Activity).window
                    val insetsController = WindowCompat.getInsetsController(window, view)
                    insetsController.isAppearanceLightStatusBars = !isDark
                    insetsController.isAppearanceLightNavigationBars = !isDark
                }
            }

            // Landscape is short: hiding the status and navigation bars hands
            // ~48dp back to the code. Swiping from an edge still reveals them,
            // and portrait keeps the normal system chrome.
            if (!view.isInEditMode) {
                DisposableEffect(layout.immersive) {
                    val window = (view.context as Activity).window
                    val controller = WindowCompat.getInsetsController(window, view)
                    controller.systemBarsBehavior =
                        WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                    if (layout.immersive) {
                        controller.hide(WindowInsetsCompat.Type.systemBars())
                    } else {
                        controller.show(WindowInsetsCompat.Type.systemBars())
                    }
                    onDispose { controller.show(WindowInsetsCompat.Type.systemBars()) }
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
                    // Immersive landscape still has to dodge a camera cutout,
                    // which safeDrawing carries once the bars are hidden.
                    contentWindowInsets = if (layout.immersive) {
                        WindowInsets.safeDrawing
                    } else {
                        ScaffoldDefaults.contentWindowInsets
                    },
                    bottomBar = {
                        if (!layout.useRail) {
                            BottomNavBar(
                                currentScreen = currentScreen,
                                onNavigate = viewModel::navigateTo,
                                colors = colors
                            )
                        }
                    }
                ) { innerPadding ->
                    Row(
                        modifier = Modifier.fillMaxSize()
                    ) {
                        if (layout.useRail) {
                            AppNavigationRail(
                                currentScreen = currentScreen,
                                onNavigate = viewModel::navigateTo,
                                colors = colors,
                                insets = innerPadding
                            )
                        }
                        Surface(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight(),
                            color = colors.bg
                        ) {
                            // The rail owns the start edge (cutout included), so
                            // padding the content with that same start inset
                            // again leaves a dead band between rail and code.
                            val contentPadding = if (layout.useRail) {
                                PaddingValues(
                                    top = innerPadding.calculateTopPadding(),
                                    bottom = innerPadding.calculateBottomPadding(),
                                    end = innerPadding.calculateEndPadding(
                                        LocalLayoutDirection.current
                                    )
                                )
                            } else {
                                innerPadding
                            }
                            Box(modifier = Modifier.fillMaxSize().padding(contentPadding)) {
                            when (currentScreen) {
                                Screen.Files -> HomeScreen(viewModel)

                                Screen.Code -> {
                                    Column(modifier = Modifier.fillMaxSize()) {
                                        ELFTraceTopTabBar(
                                            selectedTabIndex = codeTab,
                                            tabs = listOf("Disasm", "Decompile", "Flowchart", "Hex"),
                                            onTabSelected = { viewModel.codeSubTab.value = it },
                                            compact = layout.useRail,
                                            sectionLabel = "CODE"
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
                                            onTabSelected = { viewModel.analysisSubTab.value = it },
                                            compact = layout.useRail,
                                            sectionLabel = "ANALYSIS"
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
 * Bottom navigation for portrait, where height is plentiful and a wide bar is
 * the familiar Android pattern.
 */
@Composable
private fun BottomNavBar(
    currentScreen: Screen,
    onNavigate: (Screen) -> Unit,
    colors: ELFTraceColors
) {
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
            navDestinations.forEach { destination ->
                NavigationBarItem(
                    selected = currentScreen == destination.screen,
                    onClick = { onNavigate(destination.screen) },
                    icon = { Icon(destination.icon, contentDescription = destination.label) },
                    label = { Text(destination.label, fontSize = 11.sp, maxLines = 1, softWrap = false) },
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
}

/**
 * Landscape navigation: the same four destinations in an 84dp rail, so the
 * bottom ~90dp of a ~320dp tall window goes back to the disassembly.
 */
@Composable
private fun AppNavigationRail(
    currentScreen: Screen,
    onNavigate: (Screen) -> Unit,
    colors: ELFTraceColors,
    insets: PaddingValues
) {
    // Wide enough for an 84dp column of tiles *plus* the cutout inset, instead
    // of squeezing the tiles into what is left of a fixed width.
    val startInset = insets.calculateStartPadding(LocalLayoutDirection.current)
    Row(
        modifier = Modifier
            .fillMaxHeight()
            .width(84.dp + startInset)
            // The rail paints its own full-height strip, so a camera cutout or
            // a revealed status bar leaves a surface band, never a bg gap; the
            // safe insets move the items inside it instead.
            .background(colors.surface)
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxHeight()
                .padding(insets),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // The mark anchors the rail top and its divider lands on the tab
            // bar's bottom edge beside it, so the two columns share one line
            // instead of the rail starting with a bare icon at the screen edge.
            Spacer(Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .size(26.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.primary.copy(alpha = 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "ET",
                    color = colors.primary,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.3.sp
                )
            }
            Spacer(Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .width(34.dp)
                    .height(1.dp)
                    .background(colors.border)
            )
            Spacer(Modifier.height(6.dp))

            navDestinations.forEach { destination ->
                val selected = currentScreen == destination.screen
                Column(
                    modifier = Modifier
                        .width(64.dp)
                        .height(72.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(
                            if (selected) colors.primary.copy(alpha = 0.16f)
                            else Color.Transparent
                        )
                        .clickable { onNavigate(destination.screen) },
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Icon(
                        destination.icon,
                        contentDescription = destination.label,
                        tint = if (selected) colors.primary else colors.textSecondary,
                        modifier = Modifier.size(26.dp)
                    )
                    Spacer(Modifier.height(5.dp))
                    Text(
                        destination.label,
                        color = if (selected) colors.primary else colors.textSecondary,
                        fontSize = 12.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1,
                        softWrap = false
                    )
                }
                Spacer(Modifier.height(12.dp))
            }
            Spacer(Modifier.weight(1f))
        }
        Box(
            modifier = Modifier
                .width(1.dp)
                .fillMaxHeight()
                .background(colors.border)
        )
    }
}

private data class NavDestination(val screen: Screen, val icon: ImageVector, val label: String)

private val navDestinations = listOf(
    NavDestination(Screen.Files, Icons.Default.Folder, "Files"),
    NavDestination(Screen.Code, Icons.Default.Code, "Code"),
    NavDestination(Screen.Analysis, Icons.Default.Search, "Analysis"),
    NavDestination(Screen.Plugins, Icons.Default.Extension, "Plugins")
)

/**
 * Standardized Floating Rounded-Card Top Navigation Container for ELFTrace.
 * Applies uniform horizontal insets, rounded corners, surface background, and clipped active indicator.
 */
@Composable
fun ELFTraceTopTabBar(
    selectedTabIndex: Int,
    tabs: List<String>,
    onTabSelected: (Int) -> Unit,
    compact: Boolean = false,
    sectionLabel: String? = null
) {
    val colors = LocalELFTraceColors.current
    if (compact) {
        // Landscape: two to four tabs stretched over 800dp read as four empty
        // boxes with a 200dp underline, so the compact bar is a segmented
        // control sized to its labels, parked at the trailing edge with a quiet
        // breadcrumb on the left. That way the full-width row reads as one
        // header instead of a control stranded in an otherwise empty strip.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 18.dp, end = 12.dp, top = 8.dp, bottom = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (sectionLabel != null) Eyebrow(sectionLabel)
            Spacer(modifier = Modifier.weight(1f))
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border)
            ) {
                Row(
                    modifier = Modifier.padding(3.dp),
                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    tabs.forEachIndexed { index, title ->
                        val selected = selectedTabIndex == index
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(9.dp))
                                .background(
                                    if (selected) colors.primary.copy(alpha = 0.18f)
                                    else Color.Transparent
                                )
                                .clickable { onTabSelected(index) }
                                .padding(horizontal = 18.dp, vertical = 7.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = title,
                                color = if (selected) colors.primary else colors.textSecondary,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                fontSize = 11.5.sp,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }
            }
        }
        return
    }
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
                    modifier = Modifier.height(48.dp),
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
