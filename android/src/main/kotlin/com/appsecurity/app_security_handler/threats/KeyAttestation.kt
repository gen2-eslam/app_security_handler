package com.appsecurity.app_security_handler.threats

/**
 * The parts of Android's key attestation that describe how the device started.
 *
 * The format is documented at
 * https://source.android.com/docs/security/features/keystore/attestation
 */
internal data class KeyAttestation(
    val isFromHardware: Boolean,
    val challenge: ByteArray,
    val rootOfTrust: RootOfTrust?,
    /** The apps that Android made the key for. Empty if it does not say. */
    val packages: List<String> = emptyList(),
) {
    /** [bootKey] is the hash of the key that signed the system, as lower case hex. */
    data class RootOfTrust(
        val isLocked: Boolean,
        val bootState: Int,
        val bootKey: String = "",
    )

    companion object {
        const val OID = "1.3.6.1.4.1.11129.2.1.17"
        private const val ROOT_OF_TRUST_TAG = 704
        private const val APPLICATION_ID_TAG = 709

        /**
         * Reads the value of the [OID] extension, as Java returns it: wrapped in
         * an OCTET STRING. Throws if it is not valid DER.
         */
        fun parse(extension: ByteArray): KeyAttestation {
            val fields = Der.read(Der.read(extension).single().value).single().children()
            // Version, security level, the same two for KeyMint, challenge,
            // unique id, what software enforces, what hardware enforces.
            val rootOfTrust =
                fields[7].children().firstOrNull { it.tag == ROOT_OF_TRUST_TAG }
                    ?.children()?.single()?.children()
                    ?.let {
                        RootOfTrust(
                            it[1].value.single() != 0.toByte(),
                            it[2].value.single().toInt(),
                            it[0].value.joinToString("") { byte -> "%02x".format(byte) },
                        )
                    }
            return KeyAttestation(
                fields[1].value.single() != 0.toByte(),
                fields[4].value,
                rootOfTrust,
                packages(fields[6]),
            )
        }

        /** An OCTET STRING with the names and versions of the apps, and their signatures. */
        private fun packages(softwareEnforced: Der): List<String> {
            val id =
                softwareEnforced.children().firstOrNull { it.tag == APPLICATION_ID_TAG }
                    ?: return emptyList()
            val names = Der.read(id.children().single().value).single().children().first()
            return names.children().map { it.children().first().value.decodeToString() }
        }
    }
}

/** One DER value. [tag] is the tag number without its class. */
internal class Der private constructor(
    val tag: Int,
    val value: ByteArray,
) {
    fun children(): List<Der> = read(value)

    companion object {
        fun read(bytes: ByteArray): List<Der> {
            var position = 0

            fun next(): Int {
                require(position < bytes.size) { "The DER data ends too early" }
                return bytes[position++].toInt() and 0xff
            }

            fun nextTag(): Int {
                val short = next() and 0x1f
                if (short != 0x1f) return short
                var tag = 0
                do {
                    val part = next()
                    tag = (tag shl 7) or (part and 0x7f)
                } while (part and 0x80 != 0)
                return tag
            }

            fun nextLength(): Int {
                val first = next()
                if (first < 0x80) return first
                require(first - 0x80 in 1..3) { "Unsupported DER length" }
                return (1..first - 0x80).fold(0) { length, _ -> (length shl 8) or next() }
            }

            return buildList {
                while (position < bytes.size) {
                    val tag = nextTag()
                    val length = nextLength()
                    require(length <= bytes.size - position) { "The DER data ends too early" }
                    add(Der(tag, bytes.copyOfRange(position, position + length)))
                    position += length
                }
            }
        }
    }
}
