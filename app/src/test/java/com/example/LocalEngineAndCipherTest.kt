package com.example

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.firebase.VipAndPresenceRepository
import com.example.network.NetworkRouteMode
import com.example.network.NetworkRouteParser
import com.example.network.NetworkRouteSettings
import com.example.network.VercelApiClient
import com.example.network.VercelApiGenerator
import com.example.python.PyLockCipher
import com.example.ui.AppSoundEngine
import com.example.ui.PyLockPasswordMode
import com.example.ui.PyRunnerViewModel
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class LocalEngineAndCipherTest {

  private fun locateEnginePy(): File {
    return listOf(
      File("src/main/python/a9x_local_engine.py"),
      File("app/src/main/python/a9x_local_engine.py"),
    ).firstOrNull { it.isFile } ?: error("Missing a9x_local_engine.py")
  }

  private fun jsonQuote(value: String): String =
    org.json.JSONObject.quote(value).replace("\\/", "/")

  @Test
  fun `a9x_local_engine compiles cleanly and cross-verifies kotlin v9 cipher, ram imports, folder persistence, and stop`() {
    val engineFile = locateEnginePy()
    val tmpDir = File(System.getProperty("java.io.tmpdir"), "a9x_local_test_${System.nanoTime()}").apply { mkdirs() }
    try {
      val compileProc = ProcessBuilder("python3", "-m", "py_compile", engineFile.absolutePath)
        .redirectErrorStream(true)
        .start()
      assertTrue(compileProc.waitFor(10, TimeUnit.SECONDS))
      val compileOut = compileProc.inputStream.readBytes().toString(Charsets.UTF_8)
      assertEquals("python3 py_compile failed: $compileOut", 0, compileProc.exitValue())

      val pyCryptoOk = runCatching {
        ProcessBuilder("python3", "-c", "import Crypto.Cipher.AES").start().waitFor() == 0
      }.getOrDefault(false)

      val masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
      val masterKeyB64 = Base64.getEncoder().encodeToString(masterKey)
      val shieldPwd = PyLockCipher.withUnmaskedAppShieldPassword { it }

      // Create V9 .A9X (7 days and lifetime=0) + forged V7 header bytes
      val nowMs = System.currentTimeMillis()
      val mainPy = """
        import os, pathlib, sys
        import helper_mod
        print(f"BANNER_TTY={sys.stdout.isatty()}:{os.get_terminal_size().columns}x{os.get_terminal_size().lines}")
        print(f"HELPER_MSG={helper_mod.greet('V9')}")
        pathlib.Path("accounts.json").write_text('{"id":101}', encoding="utf-8")
        pathlib.Path("data").mkdir(exist_ok=True)
        pathlib.Path("data/state.txt").write_text("STEP_ONE_OK", encoding="utf-8")
        ans = input("Enter code: ")
        print(f"INPUT_ECHO={ans}")
      """.trimIndent() + "\n"

      val zipBaos = ByteArrayOutputStream()
      ZipOutputStream(zipBaos).use { zos ->
        zos.putNextEntry(ZipEntry("bundle/helper_mod.py"))
        zos.write("def greet(tag):\n    return f'RAM_{tag}_OK'\n".toByteArray(Charsets.UTF_8))
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("bundle/main.py"))
        zos.write(mainPy.toByteArray(Charsets.UTF_8))
        zos.closeEntry()
      }
      val zipBytes = zipBaos.toByteArray()
      val a9xZip7d = PyLockCipher.encryptA9xBytes(
        rawBytes = zipBytes,
        originalFileName = "bot_bundle.zip",
        masterKey32 = masterKey,
        validityDays = 7,
        nowEpochMs = nowMs,
      )
      val a9xZip0d = PyLockCipher.encryptA9xBytes(
        rawBytes = zipBytes,
        originalFileName = "bot_bundle.zip",
        masterKey32 = masterKey,
        validityDays = 0,
        nowEpochMs = nowMs,
      )
      val forgedV7 = a9xZip7d.copyOf()
      val v7Tag = Mac.getInstance("HmacSHA256").apply {
        init(SecretKeySpec(masterKey, "HmacSHA256"))
      }.doFinal("A9X_HDR_V7|".toByteArray(Charsets.US_ASCII) + forgedV7.copyOfRange(8, 24))
      System.arraycopy(v7Tag, 0, forgedV7, 0, 8)

      val stealthScript = PyLockCipher.encryptToStealthA9xScript(
        sourceText = "print('STEALTH_RAM_EXEC_OK')\n",
        originalFileName = "stealth.py",
        validityDays = 5,
        nowEpochMs = nowMs,
        iterations = 2_000,
      )
      val stealthLifetime = PyLockCipher.encryptToStealthA9xScript(
        sourceText = "print('STEALTH_LIFETIME_OK')\n",
        originalFileName = "life.py",
        validityDays = 0,
        nowEpochMs = nowMs,
        iterations = 2_000,
      )
      val legacyV7Zip = PyLockCipher.encryptA9xLegacyAssetBytes(
        rawBytes = zipBytes,
        originalFileName = "legacy_bundle.zip",
        masterKey32 = masterKey,
        validityDays = 5,
        nowEpochMs = nowMs,
      )
      val legacyV7Standalone = PyLockCipher.encryptA9xLegacyAssetBytes(
        rawBytes = "print('LEGACY_V7_STANDALONE_OK')\n".toByteArray(Charsets.UTF_8),
        originalFileName = "runner_script",
        masterKey32 = masterKey,
        validityDays = 0,
        nowEpochMs = nowMs,
      )
      val arlockBytes = PyLockCipher.encryptAnyFileBytes(
        rawBytes = "print('ARLOCK_INNER_OK')\n".toByteArray(Charsets.UTF_8),
        originalFileName = "vault.py",
        password = "VaultSecret#123",
        iterations = 2_000,
      )
      val arappScript = PyLockCipher.encryptToAppExclusivePyScript(
        sourceText = "print('ARAPP_SCRIPT_EXEC_OK')\n",
        originalFileName = "arapp_main.py",
        masterKey32 = masterKey,
      )
      val pylockScript = PyLockCipher.encryptToLoaderScript(
        sourceText = "print('PYLOCK_EXEC_OK')\n",
        password = "VaultSecret#123",
        iterations = 2_000,
      )

      // Bundle protected files inside a GitHub-style wrapper ZIP to test nested unlock
      val protectedBundleZipBaos = ByteArrayOutputStream()
      ZipOutputStream(protectedBundleZipBaos).use { zos ->
        zos.putNextEntry(ZipEntry("Aset-main/script.A9X"))
        zos.write(legacyV7Standalone)
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("Aset-main/requirements.txt"))
        zos.write("demo-auto-mod>=1.0.0\nrequests\n".toByteArray(Charsets.UTF_8))
        zos.closeEntry()
      }
      val protectedBundleZipB64 = Base64.getEncoder().encodeToString(protectedBundleZipBaos.toByteArray())
      val plainZipB64 = Base64.getEncoder().encodeToString(zipBytes)

      // Create Run2 verifies persistent working folder data produced by Run1 and blocks disk .py files
      val run2ZipBaos = ByteArrayOutputStream()
      ZipOutputStream(run2ZipBaos).use { zos ->
        zos.putNextEntry(ZipEntry("main.py"))
        zos.write(
          """
          import pathlib, time
          print("READ_ACC=" + pathlib.Path("accounts.json").read_text(encoding="utf-8"))
          print("READ_STATE=" + pathlib.Path("data/state.txt").read_text(encoding="utf-8"))
          time.sleep(10)
          """.trimIndent().toByteArray(Charsets.UTF_8),
        )
        zos.closeEntry()
      }
      val run2ZipB64 = Base64.getEncoder().encodeToString(run2ZipBaos.toByteArray())

      val harness = """
        import base64, hashlib, hmac, http.server, importlib.util, io, json, os, pathlib, socketserver, struct, sys, tempfile, threading, time, zipfile, zlib
        spec = importlib.util.spec_from_file_location("a9x_local_engine", ${jsonQuote(engineFile.absolutePath)})
        eng = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(eng)

        mk = base64.b64decode(${jsonQuote(masterKeyB64)})
        workdir = tempfile.mkdtemp(prefix="a9x_wd_")
        extra_pkg_dir = tempfile.mkdtemp(prefix="a9x_mods_")
        py_crypto_ok = ${if (pyCryptoOk) "True" else "False"}

        class _Sink:
            def __init__(self):
                self.started = False
                self.chunks = []
            def onStarted(self):
                self.started = True
            def onOutput(self, txt):
                self.chunks.append(txt)
            def text(self):
                return "".join(self.chunks)

        if py_crypto_ok:
            # 1. Cross-verify Kotlin A9X V9 -> Python _unlock_a9x_v9
            a9x7 = base64.b64decode(${jsonQuote(Base64.getEncoder().encodeToString(a9xZip7d))})
            a9x0 = base64.b64decode(${jsonQuote(Base64.getEncoder().encodeToString(a9xZip0d))})
            forged_v7 = base64.b64decode(${jsonQuote(Base64.getEncoder().encodeToString(forgedV7))})
            assert eng._is_a9x_v9(a9x7, mk) is True
            assert eng._is_a9x_v9(forged_v7, mk) is False
            st_forged, _, _ = eng._unlock_a9x_v9(forged_v7, mk, ${nowMs} + 1000)
            assert st_forged == "NOT_A9X", f"Forged V7 must be rejected: {st_forged}"

            st7, dec7, name7 = eng._unlock_a9x_v9(a9x7, mk, ${nowMs} + 1000)
            assert st7 == "OK" and name7 == "bot_bundle.zip"
            st_exp, _, _ = eng._unlock_a9x_v9(a9x7, mk, ${nowMs} + 7 * 86400000)
            assert st_exp == "EXPIRED"
            st0, _, _ = eng._unlock_a9x_v9(a9x0, mk, ${nowMs} + 400 * 86400000)
            assert st0 == "OK"

            # 1b. Verify Legacy V7 .A9X, ARLOCK01, ARAPP501, PYLOCK01, and Legacy V8 Stealth .py
            lv7_zip = base64.b64decode(${jsonQuote(Base64.getEncoder().encodeToString(legacyV7Zip))})
            st_lv7, _, _ = eng._unlock_a9x_v7(lv7_zip, mk, ${nowMs} + 1000)
            assert st_lv7 == "OK"
            st_lv7_exp, _, _ = eng._unlock_a9x_v7(lv7_zip, mk, ${nowMs} + 5 * 86400000)
            assert st_lv7_exp == "EXPIRED"

            sink_arlock = _Sink()
            res_arlock = eng.execute_in_memory(11, workdir, base64.b64decode(${jsonQuote(Base64.getEncoder().encodeToString(arlockBytes))}), "vault.arlock", "VaultSecret#123", "", b"", "DIRECT_ASIA", "", [], sink_arlock)
            assert res_arlock == "EXIT:0" and "ARLOCK_INNER_OK" in sink_arlock.text(), sink_arlock.text()

            sink_arapp = _Sink()
            res_arapp = eng.execute_in_memory(12, workdir, ${jsonQuote(arappScript)}.encode("utf-8"), "arapp_main.py", "", "", mk, "DIRECT_ASIA", "", [], sink_arapp)
            assert res_arapp == "EXIT:0" and "ARAPP_SCRIPT_EXEC_OK" in sink_arapp.text(), sink_arapp.text()

            sink_pyl = _Sink()
            res_pyl = eng.execute_in_memory(13, workdir, ${jsonQuote(pylockScript)}.encode("utf-8"), "loader.py", "VaultSecret#123", "", b"", "DIRECT_ASIA", "", [], sink_pyl)
            assert res_pyl == "EXIT:0" and "PYLOCK_EXEC_OK" in sink_pyl.text(), sink_pyl.text()

            # Synthetic Legacy V8 Stealth .py payload
            from Crypto.Cipher import AES
            v8_s1, v8_s2, v8_iv = os.urandom(16), os.urandom(16), os.urandom(12)
            v8_kp = hashlib.pbkdf2_hmac("sha256", ${jsonQuote(shieldPwd)}.encode("utf-8"), v8_s1, 1500, dklen=32)
            v8_ht = hmac.new(v8_kp, b"K_H|" + v8_s1 + v8_s2, hashlib.sha256).digest()[:12].hex()
            v8_ak = hmac.new(v8_kp, b"K_A|" + v8_s2 + v8_s1[:4], hashlib.sha256).digest()
            v8_wk = hmac.new(v8_kp, b"K_W|" + v8_iv + v8_s1 + v8_s2, hashlib.sha256).digest()
            v8_env = zlib.compress(struct.pack(">HqqIH", 0xA97E, ${nowMs}, 0, 0, len(b"legacy_v8.py")) + b"legacy_v8.py" + b"print('LEGACY_V8_STEALTH_OK')\n")
            v8_cp = AES.new(v8_ak, AES.MODE_GCM, nonce=v8_iv)
            v8_cp.update(v8_s1 + v8_s2 + b"K_ENV")
            v8_ct, v8_tag = v8_cp.encrypt_and_digest(v8_env)
            v8_raw = v8_ct + v8_tag
            v8_ws = eng._whitening_stream(v8_wk, len(v8_raw))
            v8_wh = bytearray(len(v8_raw))
            for idx, bval in enumerate(v8_raw):
                xv = bval ^ v8_ws[idx]
                rv = ((xv << 3) | (xv >> 5)) & 0xFF
                tw = (idx * 53 + v8_iv[idx % 12] * 7 + v8_s1[idx % 16] * 5 + v8_s2[idx % 16]) & 0xFF
                v8_wh[idx] = (rv + tw) & 0xFF
            v8_script = f"_ab12_S1='{v8_s1.hex()}'\n_ab12_S2='{v8_s2.hex()}'\n_ab12_IV='{v8_iv.hex()}'\n_ab12_HT='{v8_ht}'\n_ab12_IT=1500\n_ab12_BIN='{base64.b64encode(bytes(v8_wh)).decode()}'\n"
            sink_v8 = _Sink()
            res_v8 = eng.execute_in_memory(14, workdir, v8_script.encode("utf-8"), "protected_legacy.py", "", ${jsonQuote(shieldPwd)}, mk, "DIRECT_ASIA", "", [], sink_v8)
            assert res_v8 == "EXIT:0" and "LEGACY_V8_STEALTH_OK" in sink_v8.text(), sink_v8.text()

            # 1c. Verify GitHub wrapper ZIP with inner protected legacy V7 extensionless script
            sink_wrap = _Sink()
            res_wrap = eng.execute_in_memory(15, workdir, base64.b64decode(${jsonQuote(protectedBundleZipB64)}), "Aset-main.zip", "", ${jsonQuote(shieldPwd)}, mk, "DIRECT_ASIA", "", [], sink_wrap)
            assert res_wrap == "EXIT:0" and "LEGACY_V7_STANDALONE_OK" in sink_wrap.text(), sink_wrap.text()

            # 2. Cross-verify Kotlin Stealth .py V9 -> Python _unlock_stealth_py_v9
            sp5 = ${jsonQuote(stealthScript)}
            sp0 = ${jsonQuote(stealthLifetime)}
            sst5, sdec5, sname5 = eng._unlock_stealth_py_v9(sp5, ${jsonQuote(shieldPwd)}, "", ${nowMs} + 1000)
            assert sst5 == "OK" and sname5 == "stealth.py" and b"STEALTH_RAM_EXEC_OK" in sdec5
            sst_exp, _, _ = eng._unlock_stealth_py_v9(sp5, ${jsonQuote(shieldPwd)}, "", ${nowMs} + 5 * 86400000)
            assert sst_exp == "EXPIRED"
            sst0, sdec0, _ = eng._unlock_stealth_py_v9(sp0, ${jsonQuote(shieldPwd)}, "", ${nowMs} + 500 * 86400000)
            assert sst0 == "OK" and b"STEALTH_LIFETIME_OK" in sdec0
            sst_bad, _, _ = eng._unlock_stealth_py_v9(sp5, "WrongPassword!", "", ${nowMs} + 1000)
            assert sst_bad == "AUTH_ERROR"

        # 2b. Verify one-time automatic module installation from PyPI (first run installs, second run never hits PyPI)
        whl_buf = io.BytesIO()
        with zipfile.ZipFile(whl_buf, "w") as wz:
            wz.writestr("demo_auto_mod/__init__.py", "def hello():\n    return 'AUTO_MOD_INSTALLED_OK'\n")
            wz.writestr("demo_auto_mod-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo-auto-mod\nVersion: 1.0.0\n")
            wz.writestr("demo_auto_mod-1.0.0.dist-info/WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
        whl_bytes = whl_buf.getvalue()
        pypi_hits = {"count": 0}

        class _MockPyPi(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_GET(self):
                pypi_hits["count"] += 1
                if self.path == "/pypi/demo-auto-mod/json":
                    body = json.dumps({
                        "info": {"name": "demo-auto-mod", "version": "1.0.0", "requires_dist": []},
                        "urls": [{"packagetype": "bdist_wheel", "filename": "demo_auto_mod-1.0.0-py3-none-any.whl", "url": f"http://127.0.0.1:{httpd.server_address[1]}/files/demo_auto_mod-1.0.0-py3-none-any.whl"}],
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.endswith(".whl"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(whl_bytes)
                else:
                    self.send_response(404)
                    self.end_headers()

        httpd = socketserver.TCPServer(("127.0.0.1", 0), _MockPyPi)
        srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        srv_thread.start()
        pypi_url = f"http://127.0.0.1:{httpd.server_address[1]}"
        mod_script = b"import demo_auto_mod\nprint('RESULT=' + demo_auto_mod.hello())\n"

        sink_mod1 = _Sink()
        res_m1 = eng.execute_in_memory(21, workdir, mod_script, "mod_test.py", "", "", b"", "DIRECT_ASIA", "", [], sink_mod1, extra_pkg_dir, pypi_url)
        assert res_m1 == "EXIT:0", f"First module run failed: {res_m1} out={sink_mod1.text()}"
        assert "Installed module: demo-auto-mod" in sink_mod1.text()
        assert "RESULT=AUTO_MOD_INSTALLED_OK" in sink_mod1.text()
        assert pypi_hits["count"] == 2
        httpd.shutdown()
        httpd.server_close()

        # Second run with server shut down must NOT try to install or print installer messages
        sys.modules.pop("demo_auto_mod", None)
        sink_mod2 = _Sink()
        res_m2 = eng.execute_in_memory(22, workdir, mod_script, "mod_test.py", "", "", b"", "DIRECT_ASIA", "", [], sink_mod2, extra_pkg_dir, "http://127.0.0.1:9")
        assert res_m2 == "EXIT:0", f"Second module run failed: {res_m2} out={sink_mod2.text()}"
        assert "Checking & installing" not in sink_mod2.text()
        assert "Installed module" not in sink_mod2.text()
        assert "RESULT=AUTO_MOD_INSTALLED_OK" in sink_mod2.text()

        # 3. Execute multi-module zip strictly in RAM with interactive input & folder file creation
        payload_bytes = base64.b64decode(${jsonQuote(plainZipB64)})
        sink1 = _Sink()
        def _feed_later():
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if "Enter code:" in sink1.text():
                    eng.feed_input("A9X_OK")
                    return
                time.sleep(0.02)
        t1 = threading.Thread(target=_feed_later, daemon=True)
        t1.start()
        res1 = eng.execute_in_memory(1, workdir, payload_bytes, "bundle.zip", "", ${jsonQuote(shieldPwd)}, mk, "DIRECT_ASIA", "", [], sink1)
        assert res1 == "EXIT:0", f"Unexpected res1={res1} out={sink1.text()}"
        assert sink1.started is True
        assert "BANNER_TTY=True:80x24" in sink1.text()
        assert "HELPER_MSG=RAM_V9_OK" in sink1.text()
        assert "INPUT_ECHO=A9X_OK" in sink1.text()
        # No .py source file must ever touch disk in workdir
        py_on_disk = [str(p) for p in pathlib.Path(workdir).rglob("*.py")]
        assert py_on_disk == [], f"Disk leaked .py files: {py_on_disk}"
        assert (pathlib.Path(workdir) / ".nomedia").is_file()
        assert "helper_mod" not in sys.modules

        # 4. Run 2 reads accounts.json + data/state.txt from persistent folder & responds cleanly to request_stop()
        sink2 = _Sink()
        def _stop_later():
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if "READ_STATE=STEP_ONE_OK" in sink2.text():
                    eng.request_stop()
                    return
                time.sleep(0.02)
        t2 = threading.Thread(target=_stop_later, daemon=True)
        t2.start()
        res2 = eng.execute_in_memory(2, workdir, base64.b64decode(${jsonQuote(run2ZipB64)}), "run2.zip", "", "", b"", "DIRECT_ASIA", "", [], sink2)
        assert res2 == "EXIT:130", f"Expected interrupted exit code 130, got {res2}: {sink2.text()}"
        assert 'READ_ACC={"id":101}' in sink2.text()
        assert "READ_STATE=STEP_ONE_OK" in sink2.text()
        print("LOCAL_ENGINE_VERIFIED")
      """.trimIndent()

      val harnessFile = File(tmpDir, "harness.py")
      harnessFile.writeText(harness, Charsets.UTF_8)
      val proc = ProcessBuilder("python3", harnessFile.absolutePath)
        .redirectErrorStream(true)
        .start()
      assertTrue("Local engine Python harness timed out", proc.waitFor(15, TimeUnit.SECONDS))
      val out = proc.inputStream.readBytes().toString(Charsets.UTF_8)
      assertEquals("Local engine harness failed:\n$out", 0, proc.exitValue())
      assertTrue("Missing verification marker in:\n$out", out.contains("LOCAL_ENGINE_VERIFIED"))
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `stealth py v9 supports lifetime zero and viewmodel opens directly without server gate and shows v9 intro`() {
    val t0 = 1_780_000_000_000L
    val lifetimePy = PyLockCipher.encryptToStealthA9xScript(
      sourceText = "print('LIFETIME_V9_OK')\n",
      originalFileName = "main.py",
      validityDays = 0,
      nowEpochMs = t0,
      iterations = 2_000,
    )
    assertEquals(0L, PyLockCipher.extractStealthA9xExpiryMs(lifetimePy))
    val unlocked = PyLockCipher.tryUnlockStealthA9xScript(
      scriptText = lifetimePy,
      nowEpochMs = t0 + 400L * 86_400_000L,
    )
    assertTrue(unlocked is PyLockCipher.A9xUnlockResult.Success)
    val ok = unlocked as PyLockCipher.A9xUnlockResult.Success
    assertEquals(0, ok.validityDays)
    assertEquals(0L, ok.expiresAtMs)
    assertEquals("print('LIFETIME_V9_OK')\n", String(ok.data.rawBytes, Charsets.UTF_8))

    val app = ApplicationProvider.getApplicationContext<Context>() as Application
    assertEquals("VERSION 9", app.getString(R.string.intro_version_badge))
    val vm = PyRunnerViewModel(app, VipAndPresenceRepository(app))
    val state = vm.uiState.value
    assertEquals(PyLockPasswordMode.STEALTH_PY_A9X, PyLockPasswordMode.entries.first())
    assertEquals(NetworkRouteMode.DIRECT_ASIA, state.networkRouteSettings.mode)
    assertFalse(state.showAdminDialog)
  }

  @Test
  fun `network route parser, vercel generator, sound engine, and config stripper work cleanly`() {
    assertEquals("http://103.10.20.30:8080", NetworkRouteParser.normalizeProxyUrl("103.10.20.30:8080"))
    assertEquals(
      "http://bduser:bdpass@103.10.20.30:8080",
      NetworkRouteParser.normalizeProxyUrl("103.10.20.30:8080:bduser:bdpass"),
    )
    assertEquals(
      "socks5h://u1:p1@45.67.89.10:1080",
      NetworkRouteParser.normalizeProxyUrl("socks5://u1:p1@45.67.89.10:1080"),
    )
    assertEquals(
      "socks5h://u1:****@45.67.89.10:1080",
      NetworkRouteParser.maskProxyForUi("socks5://u1:p1@45.67.89.10:1080"),
    )
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("http://127.0.0.1:8080"))
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("http://192.168.1.10:3128"))
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("socks5://localhost:1080"))
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("http://10.0.0.5:8080"))
    assertEquals(NetworkRouteMode.DIRECT_ASIA, NetworkRouteSettings().mode)
    assertEquals(NetworkRouteMode.DIRECT_ASIA, NetworkRouteMode.fromWire(null))

    val js = VercelApiGenerator.generateApiHandlerJs(
      firestoreProjectId = "demo-project",
      firestoreDatabaseId = "custom-db",
      hmacSecret = "a".repeat(64),
      requestPass = "ReqPass@V5",
      adminSecret = "AdmPass@V5",
      masterKey = "b".repeat(64),
    )
    assertEquals(4, VercelApiClient.REQUIRED_GATEWAY_REV)
    assertTrue(js.contains("const GATEWAY_REV = 5"))
    assertTrue(js.contains("groupJoinEnabled"))
    assertTrue(js.contains("push-config"))

    val raw = mutableMapOf<String, Any>(
      "vercelApiUrl" to "https://ariyan-glory-pro-v7.vercel.app/api/v5",
      "vercelCertPins" to "sha256/abc",
      "notifEnabled" to true,
      "announcement" to "Hello",
      "groupJoinEnabled" to true,
      "railwayRunnerUrl" to "https://runner.up.railway.app",
      "opId" to "op_123",
    )
    val stripped = VipAndPresenceRepository.stripLegacyOptionalConfigKeys(raw)
    assertEquals("https://ariyan-glory-pro-v7.vercel.app/api/v5", stripped["vercelApiUrl"])
    assertEquals("op_123", stripped["opId"])
    assertFalse(stripped.containsKey("groupJoinEnabled"))
    assertFalse(stripped.containsKey("railwayRunnerUrl"))

    val click = AppSoundEngine.buildButtonClickSamples()
    val chime = AppSoundEngine.buildNotificationChimeSamples()
    assertTrue(click.size > 200)
    assertTrue(chime.size > click.size * 5)

    // Verify legacy V7 unlock result distinguishes Valid vs Expired vs Invalid
    val mk = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val t0 = 1_780_000_000_000L
    val v7 = PyLockCipher.encryptA9xLegacyAssetBytes("print('V7_OK')\n".toByteArray(), "old.py", mk, validityDays = 2, nowEpochMs = t0)
    val v7Ok = PyLockCipher.tryUnlockA9xLegacyResult(v7, mk, nowEpochMs = t0 + 1_000L)
    assertTrue(v7Ok is PyLockCipher.A9xUnlockResult.Success)
    val v7Exp = PyLockCipher.tryUnlockA9xLegacyResult(v7, mk, nowEpochMs = t0 + 2L * 86_400_000L)
    assertTrue(v7Exp is PyLockCipher.A9xUnlockResult.Expired)

    // Verify Proxy button UI files & route button/dialog were removed completely
    val screenFile = listOf(
      File("src/main/java/com/example/ui/PyRunnerScreen.kt"),
      File("app/src/main/java/com/example/ui/PyRunnerScreen.kt"),
    ).first { it.isFile }
    val screenText = screenFile.readText()
    assertFalse(screenText.contains("FloatingProxySideButton"))
    assertFalse(screenText.contains("network_route_button"))
    assertFalse(screenText.contains("NetworkRouteDialog"))
    val floatingProxyFile = listOf(
      File("src/main/java/com/example/ui/FloatingProxySideButton.kt"),
      File("app/src/main/java/com/example/ui/FloatingProxySideButton.kt"),
    )
    assertTrue(floatingProxyFile.none { it.exists() })
  }
}
