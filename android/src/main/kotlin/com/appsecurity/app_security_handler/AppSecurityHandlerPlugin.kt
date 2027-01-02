package com.appsecurity.app_security_handler

import android.app.Activity
import android.app.KeyguardManager
import android.content.ClipboardManager
import android.content.Context
import android.media.AudioManager
import android.net.ConnectivityManager
import com.appsecurity.app_security_handler.calls.OngoingCallDetector
import com.appsecurity.app_security_handler.clipboard.SensitiveClipboard
import com.appsecurity.app_security_handler.detectors.DevModeDetector
import com.appsecurity.app_security_handler.detectors.ObservableThreatDetector
import com.appsecurity.app_security_handler.detectors.PasscodeDetector
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import com.appsecurity.app_security_handler.detectors.VpnDetector
import com.appsecurity.app_security_handler.integrity.PlayIntegrity
import com.appsecurity.app_security_handler.ipc.RejectedRequestStreamHandler
import com.appsecurity.app_security_handler.recording.ScreenRecordingDetector
import com.appsecurity.app_security_handler.screenshots.ScreenshotDetector
import com.appsecurity.app_security_handler.windows.ScreenProtections
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/** Passes calls from Dart to the detectors. It holds no detection logic. */
class AppSecurityHandlerPlugin :
    FlutterPlugin,
    ActivityAware,
    MethodChannel.MethodCallHandler {
    private lateinit var methodChannel: MethodChannel
    private var detectors = emptyMap<String, ThreatDetector>()
    private var eventChannels = emptyMap<ObservableThreatDetector, EventChannel>()
    private lateinit var screenshotChannel: EventChannel
    private val screenshotDetector = ScreenshotDetector()
    private lateinit var screenRecordingChannel: EventChannel
    private val screenRecordingDetector = ScreenRecordingDetector()
    private lateinit var threatChannel: ThreatChannel
    private lateinit var playIntegrity: PlayIntegrity
    private lateinit var callChannel: EventChannel
    private lateinit var callDetector: OngoingCallDetector
    private lateinit var rejectedRequestChannel: EventChannel
    private val rejectedRequests = RejectedRequestStreamHandler()

    // Register new screen protections in ScreenProtections.
    private val protections = ScreenProtections()
    private lateinit var clipboard: SensitiveClipboard

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        val connectivityManager =
            binding.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE)
                as ConnectivityManager
        val keyguardManager =
            binding.applicationContext.getSystemService(Context.KEYGUARD_SERVICE)
                as KeyguardManager

        // Register new detectors here.
        detectors =
            listOf(
                VpnDetector(connectivityManager),
                PasscodeDetector(keyguardManager),
                DevModeDetector(binding.applicationContext.contentResolver),
            ).associateBy { it.id }

        methodChannel = MethodChannel(binding.binaryMessenger, CHANNEL)
        methodChannel.setMethodCallHandler(this)

        eventChannels =
            detectors.values.filterIsInstance<ObservableThreatDetector>().associateWith { detector ->
                EventChannel(binding.binaryMessenger, "$CHANNEL/${detector.id}").apply {
                    setStreamHandler(DetectorStreamHandler(detector))
                }
            }

        screenshotChannel = EventChannel(binding.binaryMessenger, "$CHANNEL/screenshot")
        screenshotChannel.setStreamHandler(ScreenshotStreamHandler(screenshotDetector))

        screenRecordingChannel = EventChannel(binding.binaryMessenger, "$CHANNEL/screenRecording")
        screenRecordingChannel.setStreamHandler(
            ScreenRecordingStreamHandler(screenRecordingDetector),
        )

        // Register new threat checks in ThreatChecks.
        threatChannel = ThreatChannel(binding.applicationContext)
        clipboard =
            SensitiveClipboard(
                binding.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE)
                    as ClipboardManager,
            )
        playIntegrity = PlayIntegrity.create(binding.applicationContext)
        callDetector =
            OngoingCallDetector(
                binding.applicationContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager,
            )
        callChannel = EventChannel(binding.binaryMessenger, "$CHANNEL/ongoingCall")
        callChannel.setStreamHandler(OngoingCallStreamHandler(callDetector))

        rejectedRequestChannel = EventChannel(binding.binaryMessenger, "$CHANNEL/rejected_requests")
        rejectedRequestChannel.setStreamHandler(rejectedRequests)
    }

    override fun onMethodCall(
        call: MethodCall,
        result: MethodChannel.Result,
    ) {
        if (call.method == "copySensitive") {
            clipboard.copy(call.argument<String>("text")!!)
            result.success(null)
            return
        }
        when (call.method) {
            "setProtection" ->
                protections.setEnabled(call.argument("id"), call.argument("enabled") ?: false)
            "isProtected" -> protections.isActive(call.arguments as? String)
            "clearSensitive" -> clipboard.clear()
            else -> null
        }?.let {
            result.success(it)
            return
        }
        if (threatChannel.handle(call, result)) return
        if (call.method == "requestIntegrityProof") {
            playIntegrity.request(
                // Flutter sends a small number as an Int.
                call.argument<Number>("cloudProjectNumber")!!.toLong(),
                call.argument<String>("challenge")!!,
                onProof = { proof ->
                    if (call.argument<Boolean>("keyAttestation") == true) {
                        threatChannel.addKeyAttestation(proof, call.argument("challenge")!!, result)
                    } else {
                        result.success(proof)
                    }
                },
                onError = {
                    result.error("playIntegrity", it.message, PlayIntegrity.detailsOf(it))
                },
            )
            return
        }
        val detector = if (call.method == "check") detectors[call.arguments] else null
        if (detector == null) result.notImplemented() else result.success(detector.check().toMap())
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methodChannel.setMethodCallHandler(null)
        eventChannels.forEach { (detector, channel) ->
            channel.setStreamHandler(null)
            detector.stop()
        }
        screenshotChannel.setStreamHandler(null)
        screenshotDetector.stop()
        screenRecordingChannel.setStreamHandler(null)
        screenRecordingDetector.stop()
        callChannel.setStreamHandler(null)
        callDetector.stop()
        rejectedRequestChannel.setStreamHandler(null)
        rejectedRequests.stop()
        threatChannel.close()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) = setActivity(binding.activity)

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        setActivity(binding.activity)

    override fun onDetachedFromActivityForConfigChanges() = setActivity(null)

    override fun onDetachedFromActivity() = setActivity(null)

    private fun setActivity(activity: Activity?) {
        screenshotDetector.setActivity(activity)
        screenRecordingDetector.setActivity(activity)
        protections.setActivity(activity)
    }

    private class DetectorStreamHandler(
        private val detector: ObservableThreatDetector,
    ) : EventChannel.StreamHandler {
        override fun onListen(
            arguments: Any?,
            events: EventChannel.EventSink,
        ) = detector.start { events.success(it.toMap()) }

        override fun onCancel(arguments: Any?) = detector.stop()
    }

    private class ScreenshotStreamHandler(
        private val detector: ScreenshotDetector,
    ) : EventChannel.StreamHandler {
        override fun onListen(
            arguments: Any?,
            events: EventChannel.EventSink,
        ) = detector.start(
            onEvent = { events.success(it.wireName) },
            onError = { events.error("screenshot_detection_failed", it.message, null) },
        )

        override fun onCancel(arguments: Any?) = detector.stop()
    }

    private class ScreenRecordingStreamHandler(
        private val detector: ScreenRecordingDetector,
    ) : EventChannel.StreamHandler {
        override fun onListen(
            arguments: Any?,
            events: EventChannel.EventSink,
        ) = detector.start(
            onStatus = { events.success(it.wireName) },
            onError = { events.error("screen_recording_detection_failed", it.message, null) },
        )

        override fun onCancel(arguments: Any?) = detector.stop()
    }

    private class OngoingCallStreamHandler(
        private val detector: OngoingCallDetector,
    ) : EventChannel.StreamHandler {
        override fun onListen(
            arguments: Any?,
            events: EventChannel.EventSink,
        ) = detector.start { events.success(it.wireName) }

        override fun onCancel(arguments: Any?) = detector.stop()
    }

    private companion object {
        const val CHANNEL = "app_security_handler"
    }
}
