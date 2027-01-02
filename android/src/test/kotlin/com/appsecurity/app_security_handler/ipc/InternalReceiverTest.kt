package com.appsecurity.app_security_handler.ipc

import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertFailsWith

internal class InternalReceiverTest {
    private val receiver = mock(BroadcastReceiver::class.java)
    private val filter = mock(IntentFilter::class.java)

    private fun context(
        level: Int? = PermissionInfo.PROTECTION_SIGNATURE,
        owner: String = "my.app",
        granted: Int = PackageManager.PERMISSION_GRANTED,
    ): Context {
        val packages = mock(PackageManager::class.java)
        if (level == null) {
            `when`(packages.getPermissionInfo("p", 0))
                .thenThrow(PackageManager.NameNotFoundException())
        } else {
            val info = mock(PermissionInfo::class.java)
            info.packageName = owner
            `when`(info.protection).thenReturn(level)
            `when`(packages.getPermissionInfo("p", 0)).thenReturn(info)
        }
        return mock(Context::class.java).also {
            `when`(it.packageManager).thenReturn(packages)
            `when`(it.packageName).thenReturn("my.app")
            `when`(it.checkSelfPermission("p")).thenReturn(granted)
        }
    }

    private fun register(
        context: Context,
        sdkInt: Int,
    ) = InternalReceiver.register(context, receiver, filter, "p", sdkInt)

    @Test
    fun `Android 13 closes the receiver without a permission`() {
        val context = context(level = null)
        register(context, 33)
        verify(context).registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
    }

    @Test
    fun `before Android 13 a permission closes it`() {
        val context = context()
        register(context, 32)
        verify(context).registerReceiver(receiver, filter, "p", null)
    }

    @Test
    fun `it is not registered when the permission protects nothing`() {
        for (context in listOf(
            context(level = null),
            context(level = PermissionInfo.PROTECTION_NORMAL),
            context(owner = "other.app"),
            context(granted = PackageManager.PERMISSION_DENIED),
        )) {
            assertFailsWith<IllegalStateException> { register(context, 32) }
        }
    }
}
