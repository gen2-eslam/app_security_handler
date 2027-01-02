package com.appsecurity.app_security_handler.threats

import android.Manifest
import android.annotation.SuppressLint
import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Debug
import android.os.Process
import android.provider.Settings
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
        } catch (error: Throwable) {
            // A check that fails must not crash the app or look like a good answer. Also an
            // Error, such as a missing native library.
            unknown("error:${error.javaClass.simpleName}")
        }

    fun trustCurrentDevice() {
        deviceBinding?.reset()
        biometrics?.reset()
    }

    companion object {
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
                    HookDetector(probe, name),
                    MemoryDetector(probe),
                    DebuggerDetector(
                        probe,
                        context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
                    ) { Debug.isDebuggerConnected() || Debug.waitingForDebugger() },
                    EmulatorDetector(
                        probe,
                        systemApps = {
                            // Only those that the queries in the manifest let the app see.
                            packages.getInstalledApplications(0)
                                .filter { it.flags and ApplicationInfo.FLAG_SYSTEM != 0 }
                                .map { it.packageName }
                        },
                        renderer = GraphicsProbe::renderer,
                        sensors = {
                            (context.getSystemService(Context.SENSOR_SERVICE) as SensorManager)
                                .getSensorList(Sensor.TYPE_ALL).map { it.name }
                        },
                    ),
                    AppIntegrityDetector(
                        name,
                        {
                            AppIntegrityDetector.fileHashes(
                                probe,
                                context.applicationInfo.sourceDir,
                                name,
                            )
                        },
                        { AppIntegrityDetector.certificateHashes(packages, name) },
                        probe.isDirect,
                    ),
                    UnofficialStoreDetector { UnofficialStoreDetector.installerOf(packages, name) },
                    SecureHardwareDetector(keyStore::isHardwareBacked),
                    BootloaderDetector(keyStore::attest, revokedKeys::containsAny, name),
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
                        { AccessibilityDetector.enabledServices(context) },
                        { UnofficialStoreDetector.installerOf(packages, it) },
                        { AppIntegrityDetector.certificateHashes(packages, it) },
                    ),
                    KeyboardDetector(
                        { KeyboardDetector.current(context) },
                        { UnofficialStoreDetector.installerOf(packages, it) },
                        { AppIntegrityDetector.certificateHashes(packages, it) },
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
