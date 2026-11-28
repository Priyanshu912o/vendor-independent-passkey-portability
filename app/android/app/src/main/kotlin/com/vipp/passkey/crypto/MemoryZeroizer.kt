package com.vipp.passkey.crypto

import java.util.Arrays

object MemoryZeroizer {
    fun ByteArray?.zeroize() {
        if (this != null) {
            Arrays.fill(this, 0.toByte())
        }
    }

    fun CharArray?.zeroize() {
        if (this != null) {
            Arrays.fill(this, '\u0000')
        }
    }

    inline fun <T> ByteArray.useSecret(block: (ByteArray) -> T): T {
        try {
            return block(this)
        } finally {
            Arrays.fill(this, 0.toByte())
        }
    }
}

