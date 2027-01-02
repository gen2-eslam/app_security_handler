package com.appsecurity.app_security_handler.ipc

import com.appsecurity.app_security_handler.ipc.RejectionReason.CALLER
import com.appsecurity.app_security_handler.ipc.RejectionReason.CALLER_UNKNOWN
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal class CallerPolicyTest {
    private fun hash(byte: Int): String =
        Base64.getEncoder().encodeToString(ByteArray(32) { byte.toByte() })

    /** What Android knows: the apps of each UID, and the certificates of each app. */
    private val packages =
        mapOf(
            2 to listOf("partner"),
            3 to listOf("other"),
            4 to listOf("partner", "helper"),
            5 to listOf("partner", "second"),
            6 to listOf("unsigned"),
        )
    private val certificates =
        mapOf("partner" to listOf(1, 2), "second" to listOf(3), "helper" to listOf(1))

    private fun policy(
        vararg callers: TrustedCaller,
        isCalledFromHere: Boolean = false,
        readCallingUid: () -> Int = { 2 },
    ) = CallerPolicy(
        callers.toList(),
        ownUid = 1,
        packagesOf = { if (it == 99) throw SecurityException() else packages[it].orEmpty() },
        isSignedWith = { name, hash -> certificates[name].orEmpty().any { it.toByte() == hash[0] } },
        readCallingUid = readCallingUid,
        isCalledFromHere = { isCalledFromHere },
    )

    private fun rejected(reason: RejectionReason) =
        RequestDecision(RequestKind.CALLER, setOf(reason))

    private val allowed = RequestDecision(RequestKind.CALLER, emptySet())

    @Test
    fun `a caller needs the right name and certificate`() {
        val policy = policy(TrustedCaller("partner", hash(2)))
        assertEquals(allowed, policy.checkUid(1))
        assertEquals(allowed, policy.checkUid(2))
        assertEquals(rejected(CALLER), policy.checkUid(3))
        assertEquals(rejected(CALLER), policy(TrustedCaller("partner", hash(9))).checkUid(2))
        // The certificate of a partner does not help an app with another name.
        assertEquals(rejected(CALLER), policy(TrustedCaller("partner", hash(3))).checkUid(5))
        assertEquals(allowed, policy(TrustedCaller("partner", hash(9), hash(1))).checkUid(2))
        assertEquals(rejected(CALLER), policy(TrustedCaller("unsigned", hash(1))).checkUid(6))
        assertEquals(rejected(CALLER), policy().checkUid(2))
    }

    @Test
    fun `every app of a shared uid must be trusted`() {
        val partner = TrustedCaller("partner", hash(1))
        assertEquals(rejected(CALLER), policy(partner).checkUid(4))
        assertEquals(allowed, policy(partner, TrustedCaller("second", hash(3))).checkUid(5))
    }

    @Test
    fun `a caller that Android does not name is not trusted`() {
        val policy = policy(TrustedCaller("partner", hash(1)))
        assertEquals(rejected(CALLER_UNKNOWN), policy.checkUid(-1))
        assertEquals(rejected(CALLER_UNKNOWN), policy.checkUid(7))
        assertEquals(rejected(CALLER_UNKNOWN), policy.checkUid(99))
    }

    @Test
    fun `outside a call nobody is the caller`() {
        val partner = TrustedCaller("partner", hash(1))
        assertEquals(allowed, policy(partner).check())
        assertEquals(
            rejected(CALLER_UNKNOWN),
            policy(partner) { throw IllegalStateException() }.check(),
        )
        // The main thread, where Android names this process.
        assertEquals(
            rejected(CALLER_UNKNOWN),
            policy(partner, isCalledFromHere = true) { 1 }.check(),
        )
        // Another process of this app.
        assertEquals(allowed, policy(partner) { 1 }.check())
    }

    @Test
    fun `a caller without a valid certificate is a mistake`() {
        assertFailsWith<IllegalArgumentException> { TrustedCaller("partner") }
        assertFailsWith<IllegalArgumentException> { TrustedCaller("partner", "AB:CD") }
        assertFailsWith<IllegalArgumentException> { TrustedCaller("partner", "AAAA") }
    }
}
