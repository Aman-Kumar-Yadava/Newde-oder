package com.example

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.firebase.VipAndPresenceRepository
import com.example.python.A9xDecodeOutcome
import com.example.python.A9xFileDecoder
import com.example.python.IntegrityGuard
import com.example.python.PyLockCipher
import com.example.python.PythonRuntimeManager
import com.example.python.RuntimeVault
import com.example.ui.PyRunnerViewModel
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class A9xDecoderAndDefaultAccessTest {

  @Test
  fun `admin panel and vip are enabled by default on startup and viewmodel decodes local a9x`() {
    val app = ApplicationProvider.getApplicationContext<Context>() as Application
    IntegrityGuard.clearTamperLockForRobolectric(app)

    val repo = VipAndPresenceRepository(app)
    val vm = PyRunnerViewModel(app, repo)
    val state = vm.uiState.value

    assertTrue("Admin should be enabled by default", state.vipState.isAdmin)
    assertTrue("VIP should be enabled by default", state.vipState.vipActive)
    assertEquals(VipAndPresenceRepository.DEFAULT_VIP_KEY_ID, state.vipState.activeKey)
    assertTrue("VIP countdown should be positive", state.vipState.remainingSeconds > 0L)
    assertTrue("Runtime VIP grant should be permitted by default", PythonRuntimeManager.isVipLaunchPermitted())
    assertFalse("Admin dialog should remain closed until tapped", state.showAdminDialog)
    assertTrue("Default VIP local load should keep admin and VIP active", repo.loadCurrentLocalVipAccess("dev1", "Pixel").let { it.isAdmin && it.vipActive })
  }

  @Test
  fun `a9x file decoder recovers main py from v9, expired v9, legacy v7, a9xbd, stealth, arlock, and nested layers`() {
    val masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val sourcePy = "def greet():\n    return 'HELLO_A9X'\nprint(greet())\n"
    val sourceBytes = sourcePy.toByteArray(Charsets.UTF_8)
    val createdMs = 1_780_000_000_000L

    // 1. V9 .A9X -> main.py
    val v9Bytes = PyLockCipher.encryptA9xBytes(
      rawBytes = sourceBytes,
      originalFileName = "main.py",
      masterKey32 = masterKey,
      validityDays = 7,
      nowEpochMs = createdMs,
    )
    val v9Decoded = A9xFileDecoder.decode(
      sourceFileName = "main.A9X",
      rawBytes = v9Bytes,
      masterKey32 = masterKey,
      nowEpochMs = createdMs + 1_000L,
    )
    assertTrue(v9Decoded is A9xDecodeOutcome.Decoded)
    v9Decoded as A9xDecodeOutcome.Decoded
    assertEquals("main.py", v9Decoded.originalFileName)
    assertArrayEquals(sourceBytes, v9Decoded.rawBytes)
    assertEquals(sourcePy, v9Decoded.textPreview)
    assertFalse(v9Decoded.wasExpired)

    // 2. Expired V9 .A9X still recovers main.py when allowExpired = true
    val expiredDecoded = A9xFileDecoder.decode(
      sourceFileName = "main.A9X",
      rawBytes = v9Bytes,
      masterKey32 = masterKey,
      allowExpired = true,
      nowEpochMs = createdMs + 10L * 86_400_000L,
    )
    assertTrue(expiredDecoded is A9xDecodeOutcome.Decoded)
    expiredDecoded as A9xDecodeOutcome.Decoded
    assertEquals("main.py", expiredDecoded.originalFileName)
    assertArrayEquals(sourceBytes, expiredDecoded.rawBytes)
    assertTrue(expiredDecoded.wasExpired)

    // 3. Legacy V7 .A9X -> main.py
    val v7Bytes = PyLockCipher.encryptA9xLegacyAssetBytes(
      rawBytes = sourceBytes,
      originalFileName = "main.py",
      masterKey32 = masterKey,
      validityDays = 3,
      nowEpochMs = createdMs,
    )
    val v7Decoded = A9xFileDecoder.decode(
      sourceFileName = "main.A9X",
      rawBytes = v7Bytes,
      masterKey32 = masterKey,
      nowEpochMs = createdMs + 1_000L,
    )
    assertTrue(v7Decoded is A9xDecodeOutcome.Decoded)
    assertEquals("main.py", (v7Decoded as A9xDecodeOutcome.Decoded).originalFileName)
    assertArrayEquals(sourceBytes, v7Decoded.rawBytes)

    // 4. .a9xbd V5 -> main.py
    val a9xbdBytes = PyLockCipher.encryptA9xbdBytes(sourceBytes, "main.py", masterKey)
    val a9xbdDecoded = A9xFileDecoder.decode("main.a9xbd", a9xbdBytes, masterKey)
    assertTrue(a9xbdDecoded is A9xDecodeOutcome.Decoded)
    assertEquals("main.py", (a9xbdDecoded as A9xDecodeOutcome.Decoded).originalFileName)
    assertArrayEquals(sourceBytes, a9xbdDecoded.rawBytes)

    // 5. Stealth .py A9X (even if renamed to main.A9X) -> main.py
    val stealthScript = PyLockCipher.encryptToStealthA9xScript(
      sourceText = sourcePy,
      originalFileName = "main.py",
      validityDays = 5,
      nowEpochMs = createdMs,
      iterations = 2_000,
    )
    val stealthDecoded = A9xFileDecoder.decode(
      sourceFileName = "main.A9X",
      rawBytes = stealthScript.toByteArray(Charsets.UTF_8),
      masterKey32 = masterKey,
      nowEpochMs = createdMs + 1_000L,
    )
    assertTrue(stealthDecoded is A9xDecodeOutcome.Decoded)
    assertEquals("main.py", (stealthDecoded as A9xDecodeOutcome.Decoded).originalFileName)
    assertEquals(sourcePy, stealthDecoded.textPreview)

    // 6. Multi-layer nested A9X (V9 wrapping A9XBD wrapping main.py)
    val nestedV9 = PyLockCipher.encryptA9xBytes(
      rawBytes = a9xbdBytes,
      originalFileName = "inner.a9xbd",
      masterKey32 = masterKey,
      validityDays = 0,
      nowEpochMs = createdMs,
    )
    val nestedDecoded = A9xFileDecoder.decode("outer.A9X", nestedV9, masterKey)
    assertTrue(nestedDecoded is A9xDecodeOutcome.Decoded)
    nestedDecoded as A9xDecodeOutcome.Decoded
    assertEquals(2, nestedDecoded.layersUnwrapped)
    assertEquals("main.py", nestedDecoded.originalFileName)
    assertArrayEquals(sourceBytes, nestedDecoded.rawBytes)

    // 7. Password-protected ARLOCK01 prompts for password then decodes
    val arlockBytes = PyLockCipher.encryptAnyFileBytes(
      rawBytes = sourceBytes,
      originalFileName = "secret.py",
      password = "MyPass#2026",
      iterations = 2_000,
    )
    val needsPwd = A9xFileDecoder.decode("secret.arlock", arlockBytes, masterKey)
    assertTrue(needsPwd is A9xDecodeOutcome.PasswordRequired)
    val unlockedArlock = A9xFileDecoder.decode("secret.arlock", arlockBytes, masterKey, customPassword = "MyPass#2026")
    assertTrue(unlockedArlock is A9xDecodeOutcome.Decoded)
    assertEquals("secret.py", (unlockedArlock as A9xDecodeOutcome.Decoded).originalFileName)
    assertArrayEquals(sourceBytes, unlockedArlock.rawBytes)
  }

  @Test
  fun `fallback filename derivation turns main A9X into main py and detects zip or json`() {
    assertEquals(
      "main.py",
      A9xFileDecoder.deriveOriginalFileName(
        importedFileName = "main.A9X",
        embeddedFileName = "",
        decodedBytes = "print('ok')\n".toByteArray(Charsets.UTF_8),
      ),
    )
    assertEquals(
      "config.json",
      A9xFileDecoder.deriveOriginalFileName(
        importedFileName = "config.A9X",
        embeddedFileName = "",
        decodedBytes = "{\"ok\":true}".toByteArray(Charsets.UTF_8),
      ),
    )
    assertEquals(
      "bundle.zip",
      A9xFileDecoder.deriveOriginalFileName(
        importedFileName = "bundle.A9X",
        embeddedFileName = "",
        decodedBytes = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x00, 0x00),
      ),
    )
  }

  @Test
  fun `runtime master key round-trip decodes main A9X cleanly`() {
    val app = ApplicationProvider.getApplicationContext<Context>() as Application
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(app)!!
    try {
      val pySource = "print('APP_KEY_DECODE_OK')\n"
      val a9xBytes = PyLockCipher.encryptA9xBytes(
        rawBytes = pySource.toByteArray(Charsets.UTF_8),
        originalFileName = "main.py",
        masterKey32 = masterKey,
        validityDays = 1,
      )
      val outcome = A9xFileDecoder.decode("main.A9X", a9xBytes, masterKey)
      assertTrue(outcome is A9xDecodeOutcome.Decoded)
      outcome as A9xDecodeOutcome.Decoded
      assertEquals("main.py", outcome.originalFileName)
      assertEquals(pySource, outcome.textPreview)
    } finally {
      masterKey.fill(0)
    }
  }
}
