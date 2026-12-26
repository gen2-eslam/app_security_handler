package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionState
import com.appsecurity.app_security_handler.threats.KeyAttestation.RootOfTrust
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal class KeyAttestationTest {
    private val challenge = ByteArray(32) { it.toByte() }

    private fun der(
        tag: List<Int>,
        vararg parts: ByteArray,
    ): ByteArray {
        val value = parts.fold(ByteArray(0), ByteArray::plus)
        val length =
            if (value.size < 128) listOf(value.size) else listOf(0x82, value.size shr 8, value.size and 0xff)
        return (tag + length).map(Int::toByte).toByteArray() + value
    }

    private fun integer(value: Int) = der(listOf(2), byteArrayOf(value.toByte()))

    private fun enumerated(value: Int) = der(listOf(10), byteArrayOf(value.toByte()))

    private fun octets(value: ByteArray) = der(listOf(4), value)

    private fun extension(
        level: Int = 1,
        locked: Boolean = true,
        state: Int = 0,
    ): ByteArray {
        val rootOfTrust =
            der(
                // 704 as a long-form context tag.
                listOf(0xbf, 0x85, 0x40),
                der(
                    listOf(0x30),
                    octets(ByteArray(32)),
                    der(listOf(1), byteArrayOf(if (locked) -1 else 0)),
                    enumerated(state),
                    octets(ByteArray(32)),
                ),
            )
        return octets(
            der(
                listOf(0x30),
                integer(4), enumerated(level), integer(41), enumerated(level),
                octets(challenge), octets(ByteArray(0)),
                der(listOf(0x30), der(listOf(0xbf, 0x85, 0x3d), integer(1))),
                der(listOf(0x30), der(listOf(0xa2), integer(3)), rootOfTrust),
            ),
        )
    }

    @Test
    fun `reads the root of trust`() {
        val parsed = KeyAttestation.parse(extension(locked = false, state = 2))
        assertEquals(true, parsed.isFromHardware)
        assertContentEquals(challenge, parsed.challenge)
        assertEquals(RootOfTrust(isLocked = false, bootState = 2), parsed.rootOfTrust)
    }

    @Test
    fun `refuses data that is cut off`() {
        val whole = extension()
        assertFailsWith<IllegalArgumentException> {
            KeyAttestation.parse(whole.copyOf(whole.size - 5))
        }
    }

    private fun evaluate(
        extension: ByteArray,
        isFromGoogle: Boolean = true,
        asked: ByteArray = challenge,
    ) = BootloaderDetector.evaluate(KeyAttestation.parse(extension), asked, isFromGoogle)

    @Test
    fun `only a locked, verified and proven device is clean`() {
        assertEquals(DetectionState.INACTIVE, evaluate(extension()).state)
        assertEquals(DetectionState.UNKNOWN, evaluate(extension(level = 0)).state)
        assertEquals(DetectionState.UNKNOWN, evaluate(extension(), isFromGoogle = false).state)
        assertEquals(DetectionState.UNKNOWN, evaluate(extension(), asked = ByteArray(32)).state)
    }

    @Test
    fun `names what is wrong with the start`() {
        assertEquals(
            listOf("unlocked", "unverifiedSystem"),
            evaluate(extension(locked = false, state = 2), isFromGoogle = false).details,
        )
        assertEquals(listOf("selfSignedSystem"), evaluate(extension(state = 1)).details)
        assertEquals(listOf("verificationFailed"), evaluate(extension(state = 3)).details)
    }
}
