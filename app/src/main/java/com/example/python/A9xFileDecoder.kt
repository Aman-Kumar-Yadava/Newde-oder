package com.example.python

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

sealed class A9xDecodeOutcome {
  data class Decoded(
    val originalFileName: String,
    val rawBytes: ByteArray,
    val detectedFormat: String,
    val layersUnwrapped: Int,
    val validityDays: Int,
    val wasExpired: Boolean,
    val mimeType: String,
    val isTextPreviewable: Boolean,
    val textPreview: String,
  ) : A9xDecodeOutcome()

  data class PasswordRequired(
    val detectedFormat: String,
    val hint: String,
  ) : A9xDecodeOutcome()

  data class Failed(
    val reason: String,
  ) : A9xDecodeOutcome()
}

/**
 * Decodes local `.A9X` (V9 and legacy V7), `.a9xbd`, Stealth `.py` A9X (V9/V8),
 * `ARAPP501`, `ARLOCK01`, and `PYLOCK01` files back to their original file and filename
 * (for example, `main.A9X` -> `main.py`). Supports multi-layer unwrapping up to 5 layers.
 */
object A9xFileDecoder {
  private const val MAX_UNWRAP_LAYERS = 5
  private const val MAX_TEXT_SCAN_BYTES = 4 * 1024 * 1024
  private const val MAX_PREVIEW_BYTES = 512 * 1024
  private val PROTECTED_EXTENSIONS = listOf(".a9x", ".a9xbd", ".arlock", ".arapp")

  private data class SingleLayerOutcome(
    val decoded: ArLockDecrypted? = null,
    val formatLabel: String = "",
    val validityDays: Int = 0,
    val wasExpired: Boolean = false,
    val passwordRequiredHint: String? = null,
    val errorReason: String? = null,
  )

  fun decode(
    sourceFileName: String,
    rawBytes: ByteArray,
    masterKey32: ByteArray?,
    customPassword: String = "",
    allowExpired: Boolean = true,
    nowEpochMs: Long = System.currentTimeMillis(),
  ): A9xDecodeOutcome {
    if (rawBytes.isEmpty()) {
      return A9xDecodeOutcome.Failed("Selected file is empty.")
    }

    var currentBytes = rawBytes
    var currentHintName = sourceFileName.trim().ifBlank { "decoded_file" }
    var embeddedOriginalName = ""
    var firstFormat = ""
    var totalLayers = 0
    var detectedValidityDays = 0
    var anyLayerExpired = false

    for (layer in 0 until MAX_UNWRAP_LAYERS) {
      val step = decodeSingleLayer(
        fileNameHint = currentHintName,
        bytes = currentBytes,
        masterKey32 = masterKey32,
        customPassword = customPassword,
        allowExpired = allowExpired,
        nowEpochMs = nowEpochMs,
      )

      if (step.passwordRequiredHint != null) {
        return A9xDecodeOutcome.PasswordRequired(
          detectedFormat = step.formatLabel,
          hint = step.passwordRequiredHint,
        )
      }

      if (step.errorReason != null) {
        if (totalLayers == 0) {
          return A9xDecodeOutcome.Failed(step.errorReason)
        }
        break
      }

      val data = step.decoded ?: break
      totalLayers += 1
      if (firstFormat.isEmpty()) {
        firstFormat = step.formatLabel
      }
      if (step.validityDays > 0 && detectedValidityDays == 0) {
        detectedValidityDays = step.validityDays
      }
      if (step.wasExpired) {
        anyLayerExpired = true
      }

      currentBytes = data.rawBytes
      val sanitizedEmbedded = sanitizeFileName(data.originalFileName)
      if (sanitizedEmbedded.isNotEmpty()) {
        embeddedOriginalName = sanitizedEmbedded
        currentHintName = sanitizedEmbedded
      }
    }

    if (totalLayers == 0) {
      val cleanSource = sanitizeFileName(sourceFileName)
      val hint = if (cleanSource.endsWith(".a9x", ignoreCase = true) || cleanSource.endsWith(".a9xbd", ignoreCase = true)) {
        if (masterKey32 == null || masterKey32.size != 32) {
          "Native .A9X shield key is unavailable on this device."
        } else {
          "Could not decode '$cleanSource' — unrecognized .A9X version, mismatched app key, or corrupted container."
        }
      } else {
        "File is not a recognized .A9X, .a9xbd, Stealth .py, ARAPP501, ARLOCK01, or PYLOCK01 container."
      }
      return A9xDecodeOutcome.Failed(hint)
    }

    val resolvedFileName = deriveOriginalFileName(
      importedFileName = sourceFileName,
      embeddedFileName = embeddedOriginalName,
      decodedBytes = currentBytes,
    )
    val mimeType = inferMimeType(resolvedFileName)
    val isText = looksLikeUtf8Text(currentBytes)
    val preview = if (isText && currentBytes.size <= MAX_PREVIEW_BYTES) {
      String(currentBytes, Charsets.UTF_8)
    } else if (isText) {
      String(currentBytes.copyOf(MAX_PREVIEW_BYTES), Charsets.UTF_8) + "\n\n... (preview truncated)"
    } else {
      ""
    }

    return A9xDecodeOutcome.Decoded(
      originalFileName = resolvedFileName,
      rawBytes = currentBytes,
      detectedFormat = firstFormat,
      layersUnwrapped = totalLayers,
      validityDays = detectedValidityDays,
      wasExpired = anyLayerExpired,
      mimeType = mimeType,
      isTextPreviewable = isText,
      textPreview = preview,
    )
  }

  private fun decodeSingleLayer(
    fileNameHint: String,
    bytes: ByteArray,
    masterKey32: ByteArray?,
    customPassword: String,
    allowExpired: Boolean,
    nowEpochMs: Long,
  ): SingleLayerOutcome {
    val hasMasterKey = masterKey32 != null && masterKey32.size == 32

    if (hasMasterKey && PyLockCipher.isA9xBytes(bytes, masterKey32!!)) {
      return unlockA9xBinary(
        formatLabel = "A9X V9 Container",
        bytes = bytes,
        masterKey32 = masterKey32,
        isLegacyV7 = false,
        allowExpired = allowExpired,
        nowEpochMs = nowEpochMs,
      )
    }

    if (hasMasterKey && PyLockCipher.isA9xLegacyAssetBytes(bytes, masterKey32!!)) {
      return unlockA9xBinary(
        formatLabel = "A9X V7 Legacy Container",
        bytes = bytes,
        masterKey32 = masterKey32,
        isLegacyV7 = true,
        allowExpired = allowExpired,
        nowEpochMs = nowEpochMs,
      )
    }

    if (hasMasterKey && PyLockCipher.isA9xbdBytes(bytes, masterKey32!!)) {
      val dec = PyLockCipher.tryUnlockA9xbdBytes(bytes, masterKey32)
      return if (dec != null) {
        SingleLayerOutcome(decoded = dec, formatLabel = "A9XBD V5 Container")
      } else {
        SingleLayerOutcome(
          formatLabel = "A9XBD V5 Container",
          errorReason = "Failed to decode .a9xbd container (integrity check or key mismatch).",
        )
      }
    }

    if (PyLockCipher.isArAppBytes(bytes)) {
      if (!hasMasterKey) {
        return SingleLayerOutcome(
          formatLabel = "ARAPP501 Binary",
          errorReason = "Native app key unavailable for ARAPP501 container.",
        )
      }
      val dec = PyLockCipher.tryUnlockAppExclusiveBytes(bytes, masterKey32!!)
      return if (dec != null) {
        SingleLayerOutcome(decoded = dec, formatLabel = "ARAPP501 Binary")
      } else {
        SingleLayerOutcome(
          formatLabel = "ARAPP501 Binary",
          errorReason = "Failed to decode ARAPP501 container (key mismatch or tampered bytes).",
        )
      }
    }

    if (PyLockCipher.isArLockBytes(bytes)) {
      val pwd = customPassword.trim()
      if (pwd.isEmpty()) {
        return SingleLayerOutcome(
          formatLabel = "ARLOCK01 Vault",
          passwordRequiredHint = "This ARLOCK01 container requires its password to decode.",
        )
      }
      val dec = PyLockCipher.tryUnlockAnyFileBytes(bytes, pwd)
      return if (dec != null) {
        SingleLayerOutcome(decoded = dec, formatLabel = "ARLOCK01 Vault")
      } else {
        SingleLayerOutcome(
          formatLabel = "ARLOCK01 Vault",
          errorReason = "Incorrect password or corrupted ARLOCK01 container.",
        )
      }
    }

    if (bytes.size <= MAX_TEXT_SCAN_BYTES) {
      val text = runCatching { String(bytes, Charsets.UTF_8).removePrefix("\uFEFF") }.getOrDefault("")
      if (text.isNotEmpty()) {
        val isStealthV9 = PyLockCipher.isStealthA9xScript(text)
        val isStealthV8 = !isStealthV9 && PyLockCipher.isLegacyStealthA9xScript(text)
        if (isStealthV9 || isStealthV8) {
          val label = if (isStealthV9) "Stealth A9X V9 (.py)" else "Stealth A9X V8 (.py)"
          return unlockStealthScript(
            formatLabel = label,
            scriptText = text,
            isLegacyV8 = isStealthV8,
            customPassword = customPassword,
            allowExpired = allowExpired,
            nowEpochMs = nowEpochMs,
          )
        }

        if (PyLockCipher.isArAppScript(text)) {
          if (!hasMasterKey) {
            return SingleLayerOutcome(
              formatLabel = "ARAPP501 Script",
              errorReason = "Native app key unavailable for ARAPP501 script.",
            )
          }
          val dec = PyLockCipher.tryUnlockAppExclusivePyScript(text, masterKey32!!)
          return if (dec != null) {
            SingleLayerOutcome(decoded = dec, formatLabel = "ARAPP501 Script")
          } else {
            SingleLayerOutcome(
              formatLabel = "ARAPP501 Script",
              errorReason = "Failed to decode ARAPP501 script (key mismatch or corrupted payload).",
            )
          }
        }

        if (PyLockCipher.isPyLockScript(text)) {
          val pwd = customPassword.trim()
          if (pwd.isEmpty()) {
            return SingleLayerOutcome(
              formatLabel = "PYLOCK01 Script",
              passwordRequiredHint = "This PYLOCK01 script requires its password to decode.",
            )
          }
          val unlockedText = PyLockCipher.tryUnlockLoader(text, pwd)
          return if (unlockedText != null) {
            val recoveredName = stripProtectedSuffix(fileNameHint)
              .removePrefix("protected_")
              .ifBlank { "main.py" }
              .let { if (it.contains('.')) it else "$it.py" }
            SingleLayerOutcome(
              decoded = ArLockDecrypted(
                originalFileName = recoveredName,
                rawBytes = unlockedText.toByteArray(Charsets.UTF_8),
              ),
              formatLabel = "PYLOCK01 Script",
            )
          } else {
            SingleLayerOutcome(
              formatLabel = "PYLOCK01 Script",
              errorReason = "Incorrect password for PYLOCK01 script.",
            )
          }
        }
      }
    }

    return SingleLayerOutcome()
  }

  private fun unlockA9xBinary(
    formatLabel: String,
    bytes: ByteArray,
    masterKey32: ByteArray,
    isLegacyV7: Boolean,
    allowExpired: Boolean,
    nowEpochMs: Long,
  ): SingleLayerOutcome {
    val first = if (isLegacyV7) {
      PyLockCipher.tryUnlockA9xLegacyResult(bytes, masterKey32, nowEpochMs = nowEpochMs)
    } else {
      PyLockCipher.tryUnlockA9xResult(bytes, masterKey32, nowEpochMs = nowEpochMs)
    }
    return when (first) {
      is PyLockCipher.A9xUnlockResult.Success -> SingleLayerOutcome(
        decoded = first.data,
        formatLabel = formatLabel,
        validityDays = first.validityDays,
        wasExpired = false,
      )
      is PyLockCipher.A9xUnlockResult.Expired -> {
        if (!allowExpired) {
          SingleLayerOutcome(
            formatLabel = formatLabel,
            validityDays = first.validityDays,
            wasExpired = true,
            errorReason = "This .A9X file's ${first.validityDays}-day validity has expired.",
          )
        } else {
          val bypass = if (isLegacyV7) {
            PyLockCipher.tryUnlockA9xLegacyResult(bytes, masterKey32, nowEpochMs = 1L)
          } else {
            PyLockCipher.tryUnlockA9xResult(bytes, masterKey32, nowEpochMs = 1L)
          }
          if (bypass is PyLockCipher.A9xUnlockResult.Success) {
            SingleLayerOutcome(
              decoded = bypass.data,
              formatLabel = formatLabel,
              validityDays = first.validityDays,
              wasExpired = true,
            )
          } else {
            SingleLayerOutcome(
              formatLabel = formatLabel,
              errorReason = "Failed to decode expired .A9X container.",
            )
          }
        }
      }
      PyLockCipher.A9xUnlockResult.Invalid -> SingleLayerOutcome(
        formatLabel = formatLabel,
        errorReason = "Failed to verify .A9X container authentication tag.",
      )
    }
  }

  private fun unlockStealthScript(
    formatLabel: String,
    scriptText: String,
    isLegacyV8: Boolean,
    customPassword: String,
    allowExpired: Boolean,
    nowEpochMs: Long,
  ): SingleLayerOutcome {
    val candidates = buildList {
      add("")
      val trimmed = customPassword.trim()
      if (trimmed.isNotEmpty()) add(trimmed)
    }
    for (pwd in candidates) {
      val first = if (isLegacyV8) {
        PyLockCipher.tryUnlockLegacyStealthA9xScript(scriptText, pwd, nowEpochMs = nowEpochMs)
      } else {
        PyLockCipher.tryUnlockStealthA9xScript(scriptText, pwd, nowEpochMs = nowEpochMs)
      }
      when (first) {
        is PyLockCipher.A9xUnlockResult.Success -> return SingleLayerOutcome(
          decoded = first.data,
          formatLabel = formatLabel,
          validityDays = first.validityDays,
          wasExpired = false,
        )
        is PyLockCipher.A9xUnlockResult.Expired -> {
          if (!allowExpired) {
            return SingleLayerOutcome(
              formatLabel = formatLabel,
              validityDays = first.validityDays,
              wasExpired = true,
              errorReason = "This Stealth A9X file's ${first.validityDays}-day validity has expired.",
            )
          }
          val bypass = if (isLegacyV8) {
            PyLockCipher.tryUnlockLegacyStealthA9xScript(scriptText, pwd, nowEpochMs = 1L)
          } else {
            PyLockCipher.tryUnlockStealthA9xScript(scriptText, pwd, nowEpochMs = 1L)
          }
          if (bypass is PyLockCipher.A9xUnlockResult.Success) {
            return SingleLayerOutcome(
              decoded = bypass.data,
              formatLabel = formatLabel,
              validityDays = first.validityDays,
              wasExpired = true,
            )
          }
        }
        PyLockCipher.A9xUnlockResult.Invalid -> Unit
      }
    }
    if (customPassword.isBlank()) {
      return SingleLayerOutcome(
        formatLabel = formatLabel,
        passwordRequiredHint = "This Stealth A9X script uses a custom password. Enter it to decode.",
      )
    }
    return SingleLayerOutcome(
      formatLabel = formatLabel,
      errorReason = "Failed to decode Stealth A9X script — password mismatch or corrupted payload.",
    )
  }

  fun deriveOriginalFileName(
    importedFileName: String,
    embeddedFileName: String,
    decodedBytes: ByteArray,
  ): String {
    val cleanEmbedded = sanitizeFileName(embeddedFileName)
    if (cleanEmbedded.isNotEmpty() && !hasProtectedExtension(cleanEmbedded)) {
      return cleanEmbedded
    }

    val cleanImported = sanitizeFileName(importedFileName)
    val stripped = stripProtectedSuffix(cleanImported).removePrefix("protected_").trim()
    if (stripped.isNotEmpty() && hasRegularExtension(stripped)) {
      return stripped
    }

    val stem = stripped.ifBlank { "decoded" }
    val inferredExt = inferExtensionFromBytes(decodedBytes)
    return "$stem$inferredExt"
  }

  fun inferMimeType(fileName: String): String {
    val lower = fileName.lowercase()
    return when {
      lower.endsWith(".py") -> "text/x-python"
      lower.endsWith(".json") -> "application/json"
      lower.endsWith(".txt") || lower.endsWith(".md") || lower.endsWith(".log") -> "text/plain"
      lower.endsWith(".xml") -> "application/xml"
      lower.endsWith(".html") || lower.endsWith(".htm") -> "text/html"
      lower.endsWith(".zip") -> "application/zip"
      lower.endsWith(".png") -> "image/png"
      lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
      lower.endsWith(".pdf") -> "application/pdf"
      else -> "application/octet-stream"
    }
  }

  fun looksLikeUtf8Text(bytes: ByteArray): Boolean {
    if (bytes.isEmpty()) return true
    val sampleLen = minOf(bytes.size, 8_192)
    var controlCount = 0
    for (i in 0 until sampleLen) {
      val v = bytes[i].toInt() and 0xFF
      if (v == 0) return false
      if (v < 0x09 || (v in 0x0E..0x1F)) {
        controlCount++
      }
    }
    if (controlCount * 20 > sampleLen) return false
    return try {
      val decoder = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
      val limit = if (bytes.size <= 65_536) bytes.size else 65_536
      // Avoid splitting a multi-byte UTF-8 character at the boundary
      var safeLimit = limit
      while (safeLimit > 0 && safeLimit < bytes.size && (bytes[safeLimit].toInt() and 0xC0) == 0x80) {
        safeLimit--
      }
      decoder.decode(ByteBuffer.wrap(bytes, 0, safeLimit))
      true
    } catch (_: CharacterCodingException) {
      false
    }
  }

  private fun inferExtensionFromBytes(bytes: ByteArray): String {
    if (bytes.size >= 4) {
      val b0 = bytes[0].toInt() and 0xFF
      val b1 = bytes[1].toInt() and 0xFF
      val b2 = bytes[2].toInt() and 0xFF
      val b3 = bytes[3].toInt() and 0xFF
      if (b0 == 0x50 && b1 == 0x4B && (b2 == 0x03 || b2 == 0x05)) return ".zip"
      if (b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47) return ".png"
      if (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF) return ".jpg"
      if (b0 == 0x25 && b1 == 0x50 && b2 == 0x44 && b3 == 0x46) return ".pdf"
      if (b0 == 0x1F && b1 == 0x8B) return ".gz"
    }
    if (looksLikeUtf8Text(bytes)) {
      val trimmed = String(bytes, 0, minOf(bytes.size, 4_096), Charsets.UTF_8).trim()
      if ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
        (trimmed.startsWith("[") && trimmed.endsWith("]"))
      ) {
        return ".json"
      }
      return ".py"
    }
    return ".bin"
  }

  private fun sanitizeFileName(raw: String): String {
    val leaf = raw.trim().substringAfterLast('/').substringAfterLast('\\')
    return leaf.filter { ch -> ch >= ' ' && ch != ':' && ch != '*' && ch != '?' && ch != '"' && ch != '<' && ch != '>' && ch != '|' }
      .trim()
  }

  private fun hasProtectedExtension(name: String): Boolean {
    val lower = name.lowercase()
    return PROTECTED_EXTENSIONS.any { lower.endsWith(it) }
  }

  private fun stripProtectedSuffix(name: String): String {
    var result = name
    var changed = true
    while (changed) {
      changed = false
      val lower = result.lowercase()
      for (ext in PROTECTED_EXTENSIONS) {
        if (lower.endsWith(ext)) {
          result = result.dropLast(ext.length)
          changed = true
          break
        }
      }
    }
    return result
  }

  private fun hasRegularExtension(name: String): Boolean {
    val dot = name.lastIndexOf('.')
    return dot > 0 && dot < name.length - 1
  }
}
