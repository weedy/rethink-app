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

import android.content.Context
import androidx.work.ListenableWorker
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.workDataOf
import com.celzero.bravedns.service.VpnController
import com.celzero.bravedns.shadows.ShadowBackend
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockkObject
import io.mockk.unmockkAll
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28], shadows = [ShadowBackend::class])
class BackupEncryptionTest {

    private lateinit var context: Context
    private lateinit var workDir: File

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        workDir = File(context.cacheDir, "backup_encryption_test").apply {
            deleteRecursively()
            mkdirs()
        }
        BackupCrypto.clearAllPendingPasswords()
        BackupCrypto.monotonicClockMs = { 1_000L }
        BackupHelper.isRestoreDbSwapInProgress = false
        BackupHelper.isRestoreRestartPending = false
        BackupHelper.isRestoreRestartScheduled = false
    }

    @After
    fun tearDown() {
        BackupCrypto.clearAllPendingPasswords()
        BackupCrypto.monotonicClockMs = { android.os.SystemClock.elapsedRealtime() }
        BackupHelper.isRestoreDbSwapInProgress = false
        BackupHelper.isRestoreRestartPending = false
        BackupHelper.isRestoreRestartScheduled = false
        unmockkAll()
        BackupHelper.getTempDir(context).deleteRecursively()
        workDir.deleteRecursively()
    }

    private fun writeZipFile(target: File, metadata: String, includeWgConf: Boolean): File {
        ZipOutputStream(FileOutputStream(target)).use { zos ->
            zos.putNextEntry(ZipEntry(BackupHelper.METADATA_FILENAME))
            zos.write(metadata.toByteArray(Charsets.UTF_8))
            zos.closeEntry()
            if (includeWgConf) {
                zos.putNextEntry(ZipEntry("${BackupHelper.BACKUP_WG_DIR}/1.conf"))
                zos.write("[Interface]\nPrivateKey = AAAA\n".toByteArray(Charsets.UTF_8))
                zos.closeEntry()
            }
        }
        return target
    }

    private fun encryptToBytes(
        inputFile: File,
        password: CharArray,
        kdfId: Byte = BackupCrypto.KDF_PBKDF2_HMAC_SHA256,
        iterations: Int = BackupCrypto.MIN_ITERATIONS
    ): ByteArray {
        val out = ByteArrayOutputStream()
        BackupCrypto.encryptFile(inputFile, out, password, kdfId = kdfId, iterations = iterations)
        return out.toByteArray()
    }

    private fun writeIntBE(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    @Test
    fun `round trip encrypt decrypt small payload with SHA256 and SHA1 KDFs`() {
        val inputZip = writeZipFile(
            File(workDir, "small.rbk"),
            "version:42|package:com.celzero.bravedns|createdTs:123|wgExcluded:false",
            includeWgConf = true
        )
        val originalBytes = inputZip.readBytes()
        val password = "correct horse battery staple".toCharArray()

        for (kdf in listOf(BackupCrypto.KDF_PBKDF2_HMAC_SHA256, BackupCrypto.KDF_PBKDF2_HMAC_SHA1)) {
            val encryptedBytes = encryptToBytes(inputZip, password, kdfId = kdf)
            assertTrue("expected RBKE magic for kdf=$kdf", BackupCrypto.isEncryptedBackup(encryptedBytes))

            val encryptedFile = File(workDir, "enc_$kdf.rbk").apply { writeBytes(encryptedBytes) }
            assertTrue(BackupCrypto.isEncryptedBackup(encryptedFile))

            val outputFile = File(workDir, "dec_$kdf.rbk")
            val header = FileInputStream(encryptedFile).use { input ->
                BackupCrypto.decryptToFile(input, outputFile, password)
            }
            assertEquals(BackupCrypto.VERSION_1, header.version)
            assertEquals(kdf, header.kdfId)
            assertEquals(BackupCrypto.MIN_ITERATIONS, header.iterations)
            assertEquals(BackupCrypto.SALT_SIZE, header.salt.size)
            assertEquals(BackupCrypto.NONCE_SIZE, header.nonce.size)
            assertArrayEquals(originalBytes, outputFile.readBytes())
        }
    }

    @Test
    fun `round trip encrypt decrypt multi KB payload across IO buffers`() {
        val payload = ByteArray(128 * 1024 + 37) { idx -> (idx * 31 + 7).toByte() }
        val inputFile = File(workDir, "large.rbk").apply { writeBytes(payload) }
        val password = "multi-buffer-secret!".toCharArray()

        val encryptedBytes = encryptToBytes(inputFile, password)
        assertEquals(
            BackupCrypto.HEADER_SIZE + payload.size + BackupCrypto.GCM_TAG_BYTES,
            encryptedBytes.size
        )

        val outputFile = File(workDir, "large_dec.rbk")
        BackupCrypto.decryptToFile(ByteArrayInputStream(encryptedBytes), outputFile, password)
        assertArrayEquals(payload, outputFile.readBytes())
    }

    @Test
    fun `round trip encrypt decrypt empty payload succeeds`() {
        val emptyFile = File(workDir, "empty.rbk").apply { writeBytes(ByteArray(0)) }
        val password = "empty-payload-pass".toCharArray()

        val encrypted = encryptToBytes(emptyFile, password)
        assertEquals(BackupCrypto.HEADER_SIZE + BackupCrypto.GCM_TAG_BYTES, encrypted.size)

        val outputFile = File(workDir, "empty_dec.rbk")
        BackupCrypto.decryptToFile(ByteArrayInputStream(encrypted), outputFile, password)
        assertTrue(outputFile.exists())
        assertEquals(0L, outputFile.length())
    }

    @Test
    fun `wrong password throws BackupAuthException and deletes partial output file`() {
        val payload = ByteArray(64 * 1024) { it.toByte() }
        val inputFile = File(workDir, "secret.rbk").apply { writeBytes(payload) }
        val encrypted = encryptToBytes(inputFile, "right-password".toCharArray())
        val outputFile = File(workDir, "partial_out.rbk")

        try {
            BackupCrypto.decryptToFile(
                ByteArrayInputStream(encrypted),
                outputFile,
                "wrong-password".toCharArray()
            )
            fail("Expected BackupAuthException")
        } catch (_: BackupAuthException) {
            // expected
        }
        assertFalse("partial plaintext file must be deleted on auth failure", outputFile.exists())
    }

    @Test
    fun `bit flips in header AAD nonce ciphertext and GCM tag fail authentication`() {
        val payload = ByteArray(40 * 1024) { (it xor 0x5A).toByte() }
        val inputFile = File(workDir, "tamper.rbk").apply { writeBytes(payload) }
        val password = "tamper-test-password".toCharArray()
        val valid = encryptToBytes(inputFile, password, iterations = BackupCrypto.MIN_ITERATIONS + 1)

        // Flip KDF ID (0x02 -> 0x01, still valid ID), iterations LSB, salt, nonce, ciphertext, tag.
        val tamperIndices = listOf(
            5 to 0x03, // flips 0x02 -> 0x01 (valid KDF id, fails AAD & derived key)
            9 to 0x01, // flips iterations LSB (stays in valid range, fails AAD & derived key)
            10 to 0x01, // salt first byte
            26 to 0x01, // nonce first byte
            BackupCrypto.HEADER_SIZE to 0x01, // first ciphertext byte
            valid.size - 1 to 0x80 // last GCM tag byte
        )

        for ((index, mask) in tamperIndices) {
            val mutated = valid.copyOf()
            mutated[index] = (mutated[index].toInt() xor mask).toByte()
            val outFile = File(workDir, "tampered_$index.rbk")
            try {
                BackupCrypto.decryptToFile(ByteArrayInputStream(mutated), outFile, password)
                fail("Expected BackupAuthException when flipping byte at index $index")
            } catch (_: BackupAuthException) {
                // expected
            }
            assertFalse("output file must be deleted for tamper at $index", outFile.exists())
        }
    }

    @Test
    fun `trailing garbage appended after GCM tag fails authentication and deletes output`() {
        val inputFile = File(workDir, "trailing.rbk").apply { writeBytes("hello backup".toByteArray()) }
        val password = "trailing-password".toCharArray()
        val valid = encryptToBytes(inputFile, password)

        for (extraLen in listOf(1, 32)) {
            val withTrailing = valid + ByteArray(extraLen) { 0x42 }
            val outFile = File(workDir, "trailing_out_$extraLen.rbk")
            try {
                BackupCrypto.decryptToFile(ByteArrayInputStream(withTrailing), outFile, password)
                fail("Expected BackupAuthException with $extraLen trailing bytes")
            } catch (_: BackupAuthException) {
                // expected
            }
            assertFalse(outFile.exists())
        }
    }

    @Test
    fun `invalid headers empty file truncated payload and empty passwords fail with typed errors`() {
        val inputFile = File(workDir, "valid_src.rbk").apply { writeBytes("data".toByteArray()) }
        val password = "pw".toCharArray()
        val valid = encryptToBytes(inputFile, password)
        val outFile = File(workDir, "invalid_out.rbk")

        // Empty file
        assertThrowsFormat(ByteArray(0), password, outFile)
        // Truncated magic/header
        assertThrowsFormat(BackupCrypto.MAGIC, password, outFile)
        assertThrowsFormat(valid.copyOf(BackupCrypto.HEADER_SIZE - 1), password, outFile)
        // Truncated payload (< 16-byte GCM tag)
        assertThrowsFormat(valid.copyOf(BackupCrypto.HEADER_SIZE + BackupCrypto.GCM_TAG_BYTES - 1), password, outFile)

        // Unknown version
        val badVersion = valid.copyOf().apply { this[4] = 0x02 }
        assertThrowsUnsupported(badVersion, password, outFile)

        // Unknown KDF ID
        val badKdf = valid.copyOf().apply { this[5] = 0x09 }
        assertThrowsUnsupported(badKdf, password, outFile)

        // Invalid iterations: 0, below min, above max, negative (0xFFFFFFFF)
        for (badIter in listOf(0, BackupCrypto.MIN_ITERATIONS - 1, BackupCrypto.MAX_ITERATIONS + 1, -1)) {
            val mutated = valid.copyOf()
            writeIntBE(mutated, 6, badIter)
            assertThrowsFormat(mutated, password, outFile)
        }

        // Empty password on encrypt & decrypt
        try {
            BackupCrypto.encryptFile(inputFile, ByteArrayOutputStream(), CharArray(0))
            fail("Expected BackupMissingPasswordException on encrypt")
        } catch (_: BackupMissingPasswordException) {
            // expected
        }
        try {
            BackupCrypto.decryptToFile(ByteArrayInputStream(valid), outFile, CharArray(0))
            fail("Expected BackupMissingPasswordException on decrypt")
        } catch (_: BackupMissingPasswordException) {
            // expected
        }
        assertFalse(outFile.exists())
    }

    private fun assertThrowsFormat(bytes: ByteArray, password: CharArray, outFile: File) {
        try {
            BackupCrypto.decryptToFile(ByteArrayInputStream(bytes), outFile, password)
            fail("Expected BackupFormatException")
        } catch (_: BackupFormatException) {
            // expected
        }
        assertFalse(outFile.exists())
    }

    private fun assertThrowsUnsupported(bytes: ByteArray, password: CharArray, outFile: File) {
        try {
            BackupCrypto.decryptToFile(ByteArrayInputStream(bytes), outFile, password)
            fail("Expected BackupUnsupportedException")
        } catch (_: BackupUnsupportedException) {
            // expected
        }
        assertFalse(outFile.exists())
    }

    @Test
    fun `defaultKdfId selects SHA1 below API 26 and SHA256 on API 26 plus`() {
        assertEquals(BackupCrypto.KDF_PBKDF2_HMAC_SHA1, BackupCrypto.defaultKdfId(23))
        assertEquals(BackupCrypto.KDF_PBKDF2_HMAC_SHA1, BackupCrypto.defaultKdfId(25))
        assertEquals(BackupCrypto.KDF_PBKDF2_HMAC_SHA256, BackupCrypto.defaultKdfId(26))
        assertEquals(BackupCrypto.KDF_PBKDF2_HMAC_SHA256, BackupCrypto.defaultKdfId(34))
    }

    @Test
    fun `inspectBackupArchive distinguishes encrypted RBKE and legacy plain ZIP archives`() {
        val plainZip = writeZipFile(
            File(workDir, "plain.rbk"),
            "version:42|package:com.celzero.bravedns|createdTs:123|wgExcluded:false",
            includeWgConf = true
        )
        assertFalse(BackupCrypto.isEncryptedBackup(plainZip))
        val plainInspection = FileInputStream(plainZip).use { BackupHelper.inspectBackupArchive(it) }
        assertFalse(plainInspection.isEncrypted)
        assertTrue(plainInspection.metadataFound)
        assertTrue(plainInspection.hasWgConfEntries)
        assertFalse(plainInspection.wgExcluded)

        val encryptedBytes = encryptToBytes(plainZip, "archive-pass".toCharArray())
        val encryptedInspection = BackupHelper.inspectBackupArchive(ByteArrayInputStream(encryptedBytes))
        assertTrue(encryptedInspection.isEncrypted)
        assertFalse(encryptedInspection.metadataFound)
        assertFalse(encryptedInspection.hasWgConfEntries)
        assertFalse(encryptedInspection.wgExcluded)

        assertFalse(BackupCrypto.isEncryptedBackup(ByteArray(0)))
        assertFalse(BackupCrypto.isEncryptedBackup(byteArrayOf(0x52, 0x42, 0x4B)))
        assertFalse(BackupCrypto.isEncryptedBackup(File(workDir, "nonexistent.rbk")))
    }

    @Test
    fun `one shot password registry copies consumes clears checks purpose and expires`() {
        val callerPw = "one-shot-secret".toCharArray()
        val token = BackupCrypto.storePendingPassword(BackupCrypto.PasswordPurpose.BACKUP, callerPw)
        // Zeroing caller array must not affect the stored defensive copy.
        callerPw.fill('\u0000')

        val consumed = BackupCrypto.consumePendingPassword(token, BackupCrypto.PasswordPurpose.BACKUP)
        assertNotNull(consumed)
        assertEquals("one-shot-secret", String(consumed!!))
        consumed.fill('\u0000')

        // Second consume returns null.
        assertNull(BackupCrypto.consumePendingPassword(token, BackupCrypto.PasswordPurpose.BACKUP))

        // Purpose mismatch consumes and drops the entry.
        val restoreToken = BackupCrypto.storePendingPassword(
            BackupCrypto.PasswordPurpose.RESTORE,
            "restore-secret".toCharArray()
        )
        assertNull(BackupCrypto.consumePendingPassword(restoreToken, BackupCrypto.PasswordPurpose.BACKUP))
        assertNull(BackupCrypto.consumePendingPassword(restoreToken, BackupCrypto.PasswordPurpose.RESTORE))

        // Explicit clear removes entry.
        val clearedToken = BackupCrypto.storePendingPassword(
            BackupCrypto.PasswordPurpose.BACKUP,
            "clear-me".toCharArray()
        )
        BackupCrypto.clearPendingPassword(clearedToken)
        assertNull(BackupCrypto.consumePendingPassword(clearedToken, BackupCrypto.PasswordPurpose.BACKUP))

        // TTL expiry removes entry.
        var now = 1_000L
        BackupCrypto.monotonicClockMs = { now }
        val expiringToken = BackupCrypto.storePendingPassword(
            BackupCrypto.PasswordPurpose.RESTORE,
            "expire-me".toCharArray()
        )
        now += 15L * 60L * 1000L + 1L
        assertNull(BackupCrypto.consumePendingPassword(expiringToken, BackupCrypto.PasswordPurpose.RESTORE))

        // Capacity eviction drops oldest when exceeding max pending entries.
        val tokens = (0..8).map { idx ->
            BackupCrypto.storePendingPassword(BackupCrypto.PasswordPurpose.BACKUP, "pw-$idx".toCharArray())
        }
        assertNull(BackupCrypto.consumePendingPassword(tokens.first(), BackupCrypto.PasswordPurpose.BACKUP))
        val newest = BackupCrypto.consumePendingPassword(tokens.last(), BackupCrypto.PasswordPurpose.BACKUP)
        assertNotNull(newest)
        assertEquals("pw-8", String(newest!!))
        newest.fill('\u0000')
    }

    @Test
    fun `restore worker fails cleanly on missing or wrong password without touching live state`() = runBlocking {
        mockkObject(VpnController)
        every { VpnController.hasTunnel() } returns false
        coEvery { VpnController.stopAwait(any(), any(), any()) } returns Unit
        every { VpnController.start(any(), any()) } returns true

        val plainZip = writeZipFile(
            File(workDir, "worker_src.rbk"),
            "version:42|package:com.celzero.bravedns|createdTs:123|wgExcluded:false",
            includeWgConf = true
        )
        val encryptedFile = File(workDir, "worker_enc.rbk").apply {
            writeBytes(encryptToBytes(plainZip, "worker-pass".toCharArray()))
        }

        // 1. Encrypted archive without password token -> ERR_PASSWORD_REQUIRED.
        val noPwWorker = TestListenableWorkerBuilder<RestoreAgent>(
            context,
            inputData = workDataOf(BackupHelper.DATA_BUILDER_RESTORE_PATH to encryptedFile.absolutePath)
        ).build()
        val noPwResult = noPwWorker.doWork()
        assertTrue(noPwResult is ListenableWorker.Result.Failure)
        assertEquals(
            BackupHelper.ERR_PASSWORD_REQUIRED,
            noPwResult.outputData.getString(BackupHelper.DATA_ERROR_REASON)
        )
        assertFalse(BackupHelper.isRestoreRestartPending)

        // 2. Wrong password token -> ERR_DECRYPT_FAILED, temp plaintext removed.
        val wrongToken = BackupCrypto.storePendingPassword(
            BackupCrypto.PasswordPurpose.RESTORE,
            "not-the-right-pass".toCharArray()
        )
        val wrongPwWorker = TestListenableWorkerBuilder<RestoreAgent>(
            context,
            inputData = workDataOf(
                BackupHelper.DATA_BUILDER_RESTORE_PATH to encryptedFile.absolutePath,
                BackupHelper.DATA_BUILDER_PASSWORD_TOKEN to wrongToken
            )
        ).build()
        val wrongPwResult = wrongPwWorker.doWork()
        assertTrue(wrongPwResult is ListenableWorker.Result.Failure)
        assertEquals(
            BackupHelper.ERR_DECRYPT_FAILED,
            wrongPwResult.outputData.getString(BackupHelper.DATA_ERROR_REASON)
        )
        assertFalse(File(BackupHelper.getTempDir(context), BackupHelper.TEMP_DECRYPTED_FILE_NAME).exists())
        assertFalse(BackupHelper.isRestoreRestartPending)

        // 3. Stale/missing token (simulating process death) -> ERR_PASSWORD_REQUIRED.
        val stalePwWorker = TestListenableWorkerBuilder<RestoreAgent>(
            context,
            inputData = workDataOf(
                BackupHelper.DATA_BUILDER_RESTORE_PATH to encryptedFile.absolutePath,
                BackupHelper.DATA_BUILDER_PASSWORD_TOKEN to "missing-token-after-death"
            )
        ).build()
        val staleResult = stalePwWorker.doWork()
        assertTrue(staleResult is ListenableWorker.Result.Failure)
        assertEquals(
            BackupHelper.ERR_PASSWORD_REQUIRED,
            staleResult.outputData.getString(BackupHelper.DATA_ERROR_REASON)
        )
    }

    @Test
    fun `backup worker fails cleanly when password token is lost instead of writing plaintext`() = runBlocking {
        val outFile = File(workDir, "lost_token_out.rbk")
        val worker = TestListenableWorkerBuilder<BackupAgent>(
            context,
            inputData = workDataOf(
                BackupHelper.DATA_BUILDER_BACKUP_PATH to outFile.absolutePath,
                BackupHelper.DATA_BUILDER_PASSWORD_TOKEN to "expired-or-lost-token"
            )
        ).build()
        val result = worker.doWork()
        assertTrue(result is ListenableWorker.Result.Failure)
        assertEquals(
            BackupHelper.ERR_PASSWORD_REQUIRED,
            result.outputData.getString(BackupHelper.DATA_ERROR_REASON)
        )
        assertFalse(outFile.exists())
    }
}
