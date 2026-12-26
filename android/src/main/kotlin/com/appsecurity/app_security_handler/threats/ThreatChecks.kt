package com.appsecurity.app_security_handler.threats

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.SuppressLint
import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Debug
import android.os.Process
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.io.File

/** Every threat check, by the name Dart uses. Register new ones here. */
internal class ThreatChecks(
    detectors: List<ThreatDetector>,
    private val deviceBinding: DeviceBindingDetector? = null,
    private val biometrics: BiometricsDetector? = null,
) {
    private val detectors = detectors.associateBy { it.id }

    /** Can take a while, so do not call it on the main thread. */
    fun check(
        id: String?,
        config: Map<*, *>,
    ): DetectionResult =
        try {
            when (val detector = detectors[id]) {
                // For example, a check that only iOS has.
                null -> unknown("notSupported")
                is ConfigurableThreatDetector -> detector.check(config)
                else -> detector.check()
            }
        } catch (error: Exception) {
            // A check that fails must not crash the app or look like a good answer.
            unknown("error:${error.javaClass.simpleName}")
        }

    fun trustCurrentDevice() {
        deviceBinding?.reset()
        biometrics?.reset()
    }

    companion object {
        private fun enabledServices(context: Context): List<EnabledService> =
            (context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager)
                .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .map {
                    val app = it.resolveInfo.serviceInfo.applicationInfo
                    EnabledService(app.packageName, app.flags and ApplicationInfo.FLAG_SYSTEM != 0)
                }
                // The app can have a service of its own.
                .filter { it.packageName != context.packageName }

        @SuppressLint("HardwareIds")
        fun create(context: Context): ThreatChecks {
            val probe = NativeProbe.create()
            val packages = context.packageManager
            val name = context.packageName
            val keyStore = KeyStoreProbe()
            val revokedKeys =
                RevokedKeys(File(context.noBackupFilesDir, "app_security_handler_revoked_keys.json"))
            val isInstalled = { app: String ->
                try {
                    packages.getPackageInfo(app, 0)
                    true
                } catch (_: PackageManager.NameNotFoundException) {
                    false
                }
            }
            val deviceBinding =
                DeviceBindingDetector(
                    context.getSharedPreferences("app_security_handler", Context.MODE_PRIVATE),
                ) { Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) }

            val biometrics =
                BiometricsDetector(
                    SystemBiometricKey(),
                    File(context.noBackupFilesDir, "app_security_handler_biometrics"),
                )

            return ThreatChecks(
                listOf(
                    RootDetector(probe, isInstalled, Build.TAGS),
                    HookDetector(probe),
                    DebuggerDetector(
                        probe,
                        context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
                    ) { Debug.isDebuggerConnected() || Debug.waitingForDebugger() },
                    EmulatorDetector(probe),
                    AppIntegrityDetector(
                        name,
                        {
                            AppIntegrityDetector.fileHashes(
                                probe,
                                context.applicationInfo.sourceDir,
                                name,
                            )
                        },
                    ) {
                        AppIntegrityDetector.certificateHashes(packages, name)
                    },
                    UnofficialStoreDetector { UnofficialStoreDetector.installerOf(packages, name) },
                    SecureHardwareDetector(keyStore::isHardwareBacked),
                    BootloaderDetector(keyStore::attest, revokedKeys::containsAny),
                    deviceBinding,
                    TimeSpoofingDetector(TimeSpoofingDetector::androidNetworkTime),
                    AdbDetector({ Settings.Global.getInt(context.contentResolver, it, 0) }),
                    ObfuscationDetector(),
                    TrafficInterceptionDetector(
                        {
                            TrafficInterceptionDetector.proxyOf(
                                context.getSystemService(Context.CONNECTIVITY_SERVICE)
                                    as ConnectivityManager,
                            )
                        },
                        TrafficInterceptionDetector::userAuthorities,
                    ),
                    InsecureSettingsDetector { InsecureSettingsDetector.read(context) },
                    MultiInstanceDetector(name, context.applicationInfo.dataDir) {
                        packages.getPackagesForUid(Process.myUid()).orEmpty().toList()
                    },
                    WifiDetector(
                        context.getSystemService(Context.CONNECTIVITY_SERVICE)
                            as ConnectivityManager,
                    ),
                    LocationSpoofingDetector(
                        context.getSystemService(Context.LOCATION_SERVICE) as LocationManager,
                    ) {
                        context.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) ==
                            PackageManager.PERMISSION_GRANTED
                    },
                    biometrics,
                    OutdatedSystemDetector(),
                    AccessibilityDetector(
                        { enabledServices(context) },
                        { UnofficialStoreDetector.installerOf(packages, it) },
                    ),
                    KeyboardDetector(
                        { KeyboardDetector.current(context) },
                        { UnofficialStoreDetector.installerOf(packages, it) },
                    ),
                    AutomationDetector(
                        isInstalled,
                        ActivityManager::isUserAMonkey,
                        {
                            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                                ActivityManager.isRunningInUserTestHarness()
                        },
                    ),
                ),
                deviceBinding,
                biometrics,
            )
        }
    }
}
