/*
 * Copyright 2026 RethinkDNS and its authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.celzero.bravedns.backup

import android.os.Build
import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.security.NoSuchAlgorithmException
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Base exception for encrypted `.rbk` backup failures. */
open class BackupCryptoException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/** Raised when the encrypted backup header or payload structure is invalid or truncated. */
class BackupFormatException(message: String, cause: Throwable? = null) :
    BackupCryptoException(message, cause)

/** Raised when the encrypted backup uses an unsupported format version or unavailable KDF. */
class BackupUnsupportedException(message: String, cause: Throwable? = null) :
    BackupCryptoException(message, cause)

/** Raised when password verification or AES-GCM authentication fails (wrong password or tamper). */
class BackupAuthException(message: String, cause: Throwable? = null) :
    BackupCryptoException(message, cause)

/** Raised when an encrypted backup or password-protected request lacks a usable password. */
class BackupMissingPasswordException(message: String) : BackupCryptoException(message)

/** Parsed and validated header for an encrypted `.rbk` envelope. */
data class EncryptedBackupHeader(
    val version: Byte,
    val kdfId: Byte,
    val iterations: Int,
    val salt: ByteArray,
    val nonce: ByteArray,
    val rawHeader: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedBackupHeader) return false
        return version == other.version &&
            kdfId == other.kdfId &&
            iterations == other.iterations &&
            salt.contentEquals(other.salt) &&
            nonce.contentEquals(other.nonce) &&
            rawHeader.contentEquals(other.rawHeader)
    }

    override fun hashCode(): Int {
        var result = version.toInt()
        result = 31 * result + kdfId.toInt()
        result = 31 * result + iterations
        result = 31 * result + salt.contentHashCode()
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + rawHeader.contentHashCode()
        return result
    }
}

/**
 * Versioned AES-256-GCM envelope format for optional password-encrypted `.rbk` backups.
 *
 * Binary layout (big-endian integers):
 * - `[0..3]`   4 bytes : Magic ASCII `"RBKE"` (`0x52 0x42 0x4B 0x45`)
 * - `[4]`      1 byte  : Format version (`0x01`)
 * - `[5]`      1 byte  : KDF ID (`0x01` = PBKDF2WithHmacSHA1, `0x02` = PBKDF2WithHmacSHA256)
 * - `[6..9]`   4 bytes : PBKDF2 iteration count (bounded to prevent DoS / weak headers)
 * - `[10..25]` 16 bytes: Random salt
 * - `[26..37]` 12 bytes: Random AES-GCM nonce (IV)
 * - `[38..]`   N bytes : Ciphertext followed by 16-byte GCM authentication tag
 *
 * The entire 38-byte header is authenticated as AES-GCM Additional Authenticated Data (AAD), so
 * any modification to version, KDF ID, iterations, salt, or nonce fails decryption.
 *
 * minSdk=23 note: `PBKDF2WithHmacSHA256` requires Android API 26+. API 23-25 devices fall back
 * to `PBKDF2WithHmacSHA1` and record the exact KDF ID in the header.
 */
object BackupCrypto {

    /** Purpose scope for one-shot in-memory password handoff tokens. */
    enum class PasswordPurpose {
        BACKUP,
        RESTORE
    }

    // ASCII "RBKE" - distinct from PKZIP signatures (PK\x03\x04, PK\x05\x06, PK\x07\x08).
    val MAGIC: ByteArray = byteArrayOf(0x52, 0x42, 0x4B, 0x45)

    const val VERSION_1: Byte = 0x01

    const val KDF_PBKDF2_HMAC_SHA1: Byte = 0x01
    const val KDF_PBKDF2_HMAC_SHA256: Byte = 0x02

    const val SALT_SIZE: Int = 16
    const val NONCE_SIZE: Int = 12
    const val KEY_BITS: Int = 256
    const val KEY_BYTES: Int = KEY_BITS / 8
    const val GCM_TAG_BITS: Int = 128
    const val GCM_TAG_BYTES: Int = GCM_TAG_BITS / 8

    // 4 (magic) + 1 (version) + 1 (kdf) + 4 (iterations) + 16 (salt) + 12 (nonce) = 38 bytes.
    const val HEADER_SIZE: Int = 4 + 1 + 1 + 4 + SALT_SIZE + NONCE_SIZE

    const val DEFAULT_ITERATIONS_SHA256: Int = 210_000
    const val DEFAULT_ITERATIONS_SHA1: Int = 210_000

    // Hard bounds reject zero/weak headers and prevent CPU exhaustion on untrusted files.
    const val MIN_ITERATIONS: Int = 10_000
    const val MAX_ITERATIONS: Int = 2_000_000

    // Upper cap on encrypted payload bytes (512 MiB) to prevent disk exhaustion on malformed input.
    private const val MAX_ENCRYPTED_PAYLOAD_BYTES: Long = 512L * 1024L * 1024L

    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_ALGORITHM = "AES"
    private const val KDF_ALG_SHA1 = "PBKDF2WithHmacSHA1"
    private const val KDF_ALG_SHA256 = "PBKDF2WithHmacSHA256"
    private const val IO_BUFFER_SIZE = 16 * 1024

    // One-shot in-memory password registry bounds (avoids persisting raw passwords in WorkManager DB).
    private const val PASSWORD_TTL_MS: Long = 15L * 60L * 1000L
    private const val MAX_PENDING_PASSWORDS: Int = 8

    private val secureRandom = SecureRandom()

    private class PendingPassword(
        val password: CharArray,
        val purpose: PasswordPurpose,
        val createdAtMs: Long
    ) {
        fun wipe() {
            password.fill('\u0000')
        }
    }

    private val passwordLock = Any()
    private val pendingPasswords = LinkedHashMap<String, PendingPassword>()

    // Monotonic clock hook (SystemClock.elapsedRealtime on Android; swappable in tests).
    @VisibleForTesting
    internal var monotonicClockMs: () -> Long = { SystemClock.elapsedRealtime() }

    /**
     * Stores a defensive copy of [password] in memory and returns an opaque one-shot token for
     * passing through WorkManager `Data` without persisting the password to disk.
     */
    fun storePendingPassword(purpose: PasswordPurpose, password: CharArray): String {
        if (password.isEmpty()) {
            throw BackupMissingPasswordException("Backup password cannot be empty")
        }
        val copy = password.copyOf()
        val now = monotonicClockMs()
        val token = UUID.randomUUID().toString()
        synchronized(passwordLock) {
            pruneExpiredLocked(now)
            // Evict oldest entries if registry reaches capacity so forgotten tokens cannot pile up.
            while (pendingPasswords.size >= MAX_PENDING_PASSWORDS) {
                val oldestKey = pendingPasswords.keys.firstOrNull() ?: break
                pendingPasswords.remove(oldestKey)?.wipe()
            }
            pendingPasswords[token] = PendingPassword(copy, purpose, now)
        }
        return token
    }

    /**
     * Consumes and removes the one-shot password entry for [token] if present, unexpired, and
     * matching [expectedPurpose]. Callers own the returned array and must zero it in `finally`.
     */
    fun consumePendingPassword(token: String?, expectedPurpose: PasswordPurpose): CharArray? {
        if (token.isNullOrEmpty()) return null
        val now = monotonicClockMs()
        synchronized(passwordLock) {
            pruneExpiredLocked(now)
            val entry = pendingPasswords.remove(token) ?: return null
            if (entry.purpose != expectedPurpose) {
                entry.wipe()
                return null
            }
            return entry.password
        }
    }

    /** Removes and zeroes an unconsumed password token, if present. */
    fun clearPendingPassword(token: String?) {
        if (token.isNullOrEmpty()) return
        synchronized(passwordLock) {
            pendingPasswords.remove(token)?.wipe()
        }
    }

    /** Wipes and removes all pending in-memory password tokens. */
    fun clearAllPendingPasswords() {
        synchronized(passwordLock) {
            pendingPasswords.values.forEach { it.wipe() }
            pendingPasswords.clear()
        }
    }

    private fun pruneExpiredLocked(nowMs: Long) {
        val iter = pendingPasswords.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (nowMs - entry.value.createdAtMs > PASSWORD_TTL_MS) {
                entry.value.wipe()
                iter.remove()
            }
        }
    }

    /** Selects the strongest KDF supported by the current Android API level. */
    fun defaultKdfId(sdkInt: Int = Build.VERSION.SDK_INT): Byte {
        return if (sdkInt >= Build.VERSION_CODES.O) {
            KDF_PBKDF2_HMAC_SHA256
        } else {
            KDF_PBKDF2_HMAC_SHA1
        }
    }

    /** Default PBKDF2 iteration count for [kdfId]. */
    fun defaultIterations(kdfId: Byte): Int {
        return when (kdfId) {
            KDF_PBKDF2_HMAC_SHA256 -> DEFAULT_ITERATIONS_SHA256
            KDF_PBKDF2_HMAC_SHA1 -> DEFAULT_ITERATIONS_SHA1
            else -> throw BackupUnsupportedException("Unsupported KDF id: ${kdfId.toInt() and 0xFF}")
        }
    }

    /** Returns true if [headerBytes] begins with the `RBKE` encrypted backup magic prefix. */
    fun isEncryptedBackup(headerBytes: ByteArray): Boolean {
        if (headerBytes.size < MAGIC.size) return false
        for (i in MAGIC.indices) {
            if (headerBytes[i] != MAGIC[i]) return false
        }
        return true
    }

    /** Returns true if [file] exists and begins with the `RBKE` encrypted backup magic prefix. */
    fun isEncryptedBackup(file: File): Boolean {
        if (!file.isFile || file.length() < MAGIC.size) return false
        return try {
            FileInputStream(file).use { input ->
                val buf = ByteArray(MAGIC.size)
                readUpTo(input, buf) == MAGIC.size && isEncryptedBackup(buf)
            }
        } catch (_: IOException) {
            false
        }
    }

    /**
     * Reads up to `MAGIC.size` bytes from [inputStream] without closing it and returns true if
     * they match the `RBKE` magic prefix. Advances the stream unless the caller resets it.
     */
    fun isEncryptedBackup(inputStream: InputStream): Boolean {
        val buf = ByteArray(MAGIC.size)
        val read = readUpTo(inputStream, buf)
        return read == MAGIC.size && isEncryptedBackup(buf)
    }

    /** Reads up to `buf.size` bytes from [inputStream], retrying short reads until full or EOF. */
    internal fun readUpTo(inputStream: InputStream, buf: ByteArray): Int {
        var total = 0
        while (total < buf.size) {
            val read = inputStream.read(buf, total, buf.size - total)
            if (read == -1) break
            total += read
        }
        return total
    }

    /**
     * Encrypts [inputZip] into [outputStream] using the versioned AES-256-GCM envelope format.
     * Does not close [outputStream]. The caller's [password] array is copied internally and the
     * internal copy plus derived key bytes are zeroed before returning.
     */
    fun encryptFile(
        inputZip: File,
        outputStream: OutputStream,
        password: CharArray,
        kdfId: Byte = defaultKdfId(),
        iterations: Int = defaultIterations(kdfId)
    ) {
        if (password.isEmpty()) {
            throw BackupMissingPasswordException("Encryption password cannot be empty")
        }
        if (!inputZip.isFile) {
            throw BackupFormatException("Input backup file does not exist")
        }
        validateKdfAndIterations(kdfId, iterations)

        val salt = ByteArray(SALT_SIZE)
        val nonce = ByteArray(NONCE_SIZE)
        secureRandom.nextBytes(salt)
        secureRandom.nextBytes(nonce)

        val header = buildHeader(VERSION_1, kdfId, iterations, salt, nonce)
        val keyBytes = deriveKeyBytes(password, salt, iterations, kdfId)
        val secretKey = SecretKeySpec(keyBytes, KEY_ALGORITHM)
        val cipher = try {
            Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, nonce))
                updateAAD(header)
            }
        } catch (e: GeneralSecurityException) {
            keyBytes.fill(0)
            throw BackupCryptoException("Failed to initialize backup encryption cipher", e)
        }

        try {
            outputStream.write(header)
            BufferedInputStream(FileInputStream(inputZip), IO_BUFFER_SIZE).use { input ->
                val buffer = ByteArray(IO_BUFFER_SIZE)
                while (true) {
                    val read = input.read(buffer)
                    if (read == -1) break
                    val chunk = cipher.update(buffer, 0, read)
                    if (chunk != null && chunk.isNotEmpty()) {
                        outputStream.write(chunk)
                    }
                }
            }
            val finalBlock = cipher.doFinal()
            if (finalBlock != null && finalBlock.isNotEmpty()) {
                outputStream.write(finalBlock)
            }
            outputStream.flush()
        } catch (e: GeneralSecurityException) {
            throw BackupCryptoException("Failed while encrypting backup", e)
        } finally {
            keyBytes.fill(0)
        }
    }

    /**
     * Parses and validates the 38-byte envelope header from [inputStream].
     * Throws [BackupFormatException] or [BackupUnsupportedException] on invalid headers.
     */
    fun parseHeader(inputStream: InputStream): EncryptedBackupHeader {
        val rawHeader = ByteArray(HEADER_SIZE)
        val read = readUpTo(inputStream, rawHeader)
        if (read == 0) {
            throw BackupFormatException("Encrypted backup file is empty")
        }
        if (read < HEADER_SIZE) {
            throw BackupFormatException("Encrypted backup header is truncated ($read/$HEADER_SIZE bytes)")
        }
        if (!isEncryptedBackup(rawHeader)) {
            throw BackupFormatException("Input is not an encrypted backup archive")
        }
        val version = rawHeader[4]
        if (version != VERSION_1) {
            throw BackupUnsupportedException("Unsupported encrypted backup version: ${version.toInt() and 0xFF}")
        }
        val kdfId = rawHeader[5]
        val iterations = readIntBE(rawHeader, 6)
        validateKdfAndIterations(kdfId, iterations)

        val salt = rawHeader.copyOfRange(10, 10 + SALT_SIZE)
        val nonce = rawHeader.copyOfRange(10 + SALT_SIZE, HEADER_SIZE)
        return EncryptedBackupHeader(
            version = version,
            kdfId = kdfId,
            iterations = iterations,
            salt = salt,
            nonce = nonce,
            rawHeader = rawHeader
        )
    }

    /**
     * Decrypts an encrypted backup envelope from [inputStream] into staging file [outputFile].
     *
     * Security guarantees:
     * - Authenticates the entire 38-byte header as AAD and verifies the full 128-bit GCM tag via
     *   `cipher.doFinal()` at EOF, rejecting wrong passwords, header/payload bit flips, truncation,
     *   and trailing garbage bytes appended after the tag.
     * - Deletes [outputFile] immediately on ANY failure before rethrowing, so callers never see
     *   unauthenticated plaintext bytes.
     * - Copies [password] internally and zeroes the internal copy plus derived key bytes in `finally`.
     */
    fun decryptToFile(
        inputStream: InputStream,
        outputFile: File,
        password: CharArray
    ): EncryptedBackupHeader {
        if (password.isEmpty()) {
            outputFile.delete()
            throw BackupMissingPasswordException("Decryption password cannot be empty")
        }

        val header = try {
            parseHeader(inputStream)
        } catch (t: Throwable) {
            outputFile.delete()
            throw t
        }

        val keyBytes = try {
            deriveKeyBytes(password, header.salt, header.iterations, header.kdfId)
        } catch (t: Throwable) {
            outputFile.delete()
            throw t
        }

        val secretKey = SecretKeySpec(keyBytes, KEY_ALGORITHM)
        val cipher = try {
            Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, header.nonce))
                updateAAD(header.rawHeader)
            }
        } catch (e: GeneralSecurityException) {
            keyBytes.fill(0)
            outputFile.delete()
            throw BackupCryptoException("Failed to initialize backup decryption cipher", e)
        }

        val parent = outputFile.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            keyBytes.fill(0)
            throw IOException("Cannot create staging directory for decrypted backup")
        }

        var succeeded = false
        var totalPayloadBytes = 0L
        try {
            FileOutputStream(outputFile).use { out ->
                val buffer = ByteArray(IO_BUFFER_SIZE)
                while (true) {
                    val read = inputStream.read(buffer)
                    if (read == -1) break
                    totalPayloadBytes += read
                    if (totalPayloadBytes > MAX_ENCRYPTED_PAYLOAD_BYTES) {
                        throw BackupFormatException("Encrypted backup exceeds maximum supported size")
                    }
                    val chunk = cipher.update(buffer, 0, read)
                    if (chunk != null && chunk.isNotEmpty()) {
                        out.write(chunk)
                    }
                }
                if (totalPayloadBytes < GCM_TAG_BYTES) {
                    throw BackupFormatException("Encrypted backup payload is truncated")
                }
                // Verifies the full 128-bit GCM authentication tag across header (AAD) + ciphertext.
                // Trailing bytes appended after the real tag are fed into update() above and fail here.
                val finalBlock = cipher.doFinal()
                if (finalBlock != null && finalBlock.isNotEmpty()) {
                    out.write(finalBlock)
                }
                out.flush()
            }
            succeeded = true
            return header
        } catch (e: AEADBadTagException) {
            throw BackupAuthException("Wrong password or corrupted encrypted backup", e)
        } catch (e: BadPaddingException) {
            throw BackupAuthException("Wrong password or corrupted encrypted backup", e)
        } catch (e: BackupCryptoException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw BackupAuthException("Failed to authenticate encrypted backup", e)
        } finally {
            keyBytes.fill(0)
            if (!succeeded && outputFile.exists()) {
                outputFile.delete()
            }
        }
    }

    private fun validateKdfAndIterations(kdfId: Byte, iterations: Int) {
        if (kdfId != KDF_PBKDF2_HMAC_SHA1 && kdfId != KDF_PBKDF2_HMAC_SHA256) {
            throw BackupUnsupportedException("Unsupported KDF id: ${kdfId.toInt() and 0xFF}")
        }
        if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
            throw BackupFormatException(
                "Invalid KDF iteration count: $iterations (allowed: $MIN_ITERATIONS..$MAX_ITERATIONS)"
            )
        }
    }

    private fun kdfAlgorithmName(kdfId: Byte): String {
        return when (kdfId) {
            KDF_PBKDF2_HMAC_SHA1 -> KDF_ALG_SHA1
            KDF_PBKDF2_HMAC_SHA256 -> KDF_ALG_SHA256
            else -> throw BackupUnsupportedException("Unsupported KDF id: ${kdfId.toInt() and 0xFF}")
        }
    }

    private fun deriveKeyBytes(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        kdfId: Byte
    ): ByteArray {
        val alg = kdfAlgorithmName(kdfId)
        val pwCopy = password.copyOf()
        val spec = PBEKeySpec(pwCopy, salt, iterations, KEY_BITS)
        return try {
            val factory = try {
                SecretKeyFactory.getInstance(alg)
            } catch (e: NoSuchAlgorithmException) {
                throw BackupUnsupportedException("KDF algorithm unavailable on this device: $alg", e)
            }
            factory.generateSecret(spec).encoded
                ?: throw BackupCryptoException("KDF produced empty key material")
        } catch (e: BackupCryptoException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw BackupCryptoException("Failed to derive backup encryption key", e)
        } finally {
            spec.clearPassword()
            pwCopy.fill('\u0000')
        }
    }

    private fun buildHeader(
        version: Byte,
        kdfId: Byte,
        iterations: Int,
        salt: ByteArray,
        nonce: ByteArray
    ): ByteArray {
        val header = ByteArray(HEADER_SIZE)
        System.arraycopy(MAGIC, 0, header, 0, MAGIC.size)
        header[4] = version
        header[5] = kdfId
        writeIntBE(header, 6, iterations)
        System.arraycopy(salt, 0, header, 10, SALT_SIZE)
        System.arraycopy(nonce, 0, header, 10 + SALT_SIZE, NONCE_SIZE)
        return header
    }

    private fun writeIntBE(dst: ByteArray, offset: Int, value: Int) {
        dst[offset] = ((value ushr 24) and 0xFF).toByte()
        dst[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        dst[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        dst[offset + 3] = (value and 0xFF).toByte()
    }

    private fun readIntBE(src: ByteArray, offset: Int): Int {
        return ((src[offset].toInt() and 0xFF) shl 24) or
            ((src[offset + 1].toInt() and 0xFF) shl 16) or
            ((src[offset + 2].toInt() and 0xFF) shl 8) or
            (src[offset + 3].toInt() and 0xFF)
    }
}
