package com.example.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.R
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.ImperialGoldBright
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.NeonEmerald
import com.example.ui.theme.ObsidianGoldGlass
import com.example.ui.theme.RoyalGold
import com.example.ui.theme.SignalCrimson

@Composable
internal fun A9xDecoderDialog(
  state: A9xDecoderState,
  onImportUri: (Uri) -> Unit,
  onSubmitPassword: (String) -> Unit,
  onWriteDecodedToUri: (Uri) -> Unit,
  onDownloadToDownloads: ((fileName: String, mimeType: String) -> Unit) -> Unit,
  onCopySource: () -> Unit,
  onClear: () -> Unit,
  onDismiss: () -> Unit,
) {
  val context = LocalContext.current
  var passwordInput by rememberSaveable { mutableStateOf("") }
  var passwordVisible by remember { mutableStateOf(false) }

  val importLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.OpenDocument(),
  ) { uri ->
    if (uri != null) {
      passwordInput = ""
      onImportUri(uri)
    }
  }

  val saveAsLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.CreateDocument("*/*"),
  ) { uri ->
    if (uri != null) {
      onWriteDecodedToUri(uri)
    }
  }

  Dialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(usePlatformDefaultWidth = false),
  ) {
    Surface(
      color = Color(0xFF0A101D),
      shape = RoundedCornerShape(22.dp),
      border = BorderStroke(
        width = 1.4.dp,
        brush = Brush.linearGradient(
          colors = listOf(
            ElectricCyan.copy(alpha = 0.78f),
            RoyalGold.copy(alpha = 0.72f),
            NeonEmerald.copy(alpha = 0.72f),
          ),
        ),
      ),
      shadowElevation = 20.dp,
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 14.dp, vertical = 18.dp)
        .widthIn(max = 560.dp)
        .testTag("a9x_decoder_dialog"),
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .background(
            Brush.verticalGradient(
              colors = listOf(
                ElectricCyan.copy(alpha = 0.08f),
                Color.Transparent,
                RoyalGold.copy(alpha = 0.05f),
              ),
            ),
          )
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        // Header
        Row(
          modifier = Modifier.fillMaxWidth(),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.weight(1f),
          ) {
            Surface(
              color = ElectricCyan.copy(alpha = 0.16f),
              shape = RoundedCornerShape(12.dp),
              border = BorderStroke(1.dp, ElectricCyan.copy(alpha = 0.55f)),
            ) {
              Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.size(40.dp),
              ) {
                Icon(
                  imageVector = AppIcons.LockOpen,
                  contentDescription = stringResource(R.string.cd_a9x_decoder),
                  tint = ElectricCyan,
                  modifier = Modifier.size(20.dp),
                )
              }
            }
            Column(modifier = Modifier.weight(1f)) {
              Text(
                text = stringResource(R.string.a9x_decoder_title),
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.ExtraBold),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
              )
              Text(
                text = stringResource(R.string.a9x_decoder_subtitle),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
              )
            }
          }

          IconButton(
            onClick = {
              AppSoundEngine.playButtonClick(context)
              onDismiss()
            },
            modifier = Modifier
              .size(48.dp)
              .testTag("a9x_decoder_close_btn"),
          ) {
            Icon(
              imageVector = Icons.Default.Close,
              contentDescription = stringResource(R.string.cd_close_dialog),
              tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }

        // Import Action Card
        Surface(
          color = ObsidianGoldGlass,
          shape = RoundedCornerShape(14.dp),
          border = BorderStroke(1.dp, ElectricCyan.copy(alpha = 0.36f)),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(
            modifier = Modifier
              .fillMaxWidth()
              .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Button(
                onClick = {
                  AppSoundEngine.playButtonClick(context)
                  importLauncher.launch(arrayOf("*/*"))
                },
                enabled = !state.isDecoding && !state.isSaving,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                  containerColor = ElectricCyan,
                  contentColor = Color(0xFF041418),
                ),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                modifier = Modifier
                  .weight(1f)
                  .defaultMinSize(minHeight = 48.dp)
                  .testTag("a9x_decoder_import_btn"),
              ) {
                if (state.isDecoding) {
                  CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = Color(0xFF041418),
                  )
                  Spacer(modifier = Modifier.width(8.dp))
                  Text(
                    text = stringResource(R.string.a9x_decoder_decoding),
                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.ExtraBold),
                  )
                } else {
                  Icon(
                    imageVector = AppIcons.LockOpen,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                  )
                  Spacer(modifier = Modifier.width(8.dp))
                  Text(
                    text = stringResource(R.string.a9x_decoder_import_button),
                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.ExtraBold),
                  )
                }
              }

              if (state.importedFileName.isNotBlank() || state.hasDecodedOutput || state.error != null) {
                OutlinedButton(
                  onClick = {
                    AppSoundEngine.playButtonClick(context)
                    passwordInput = ""
                    onClear()
                  },
                  enabled = !state.isDecoding && !state.isSaving,
                  shape = RoundedCornerShape(12.dp),
                  border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
                  contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                  modifier = Modifier
                    .defaultMinSize(minHeight = 48.dp)
                    .testTag("a9x_decoder_clear_btn"),
                ) {
                  Text(
                    text = stringResource(R.string.a9x_decoder_clear),
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                  )
                }
              }
            }

            Text(
              text = stringResource(R.string.a9x_decoder_supported_hint),
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }

        // Password prompt if PYLOCK01 / ARLOCK01 / custom-password file
        AnimatedVisibility(visible = state.requiresPassword) {
          Surface(
            color = RoyalGold.copy(alpha = 0.10f),
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.dp, RoyalGold.copy(alpha = 0.52f)),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(
              modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Text(
                text = state.passwordHint.ifBlank { stringResource(R.string.a9x_decoder_password_required) },
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                color = ImperialGoldBright,
              )
              OutlinedTextField(
                value = passwordInput,
                onValueChange = { passwordInput = it },
                singleLine = true,
                label = { Text(stringResource(R.string.a9x_decoder_password_label)) },
                visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                  IconButton(
                    onClick = { passwordVisible = !passwordVisible },
                    modifier = Modifier.size(48.dp),
                  ) {
                    Icon(
                      imageVector = if (passwordVisible) AppIcons.VisibilityOff else AppIcons.Visibility,
                      contentDescription = stringResource(R.string.cd_toggle_password),
                    )
                  }
                },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(
                  onDone = { onSubmitPassword(passwordInput) },
                ),
                colors = OutlinedTextFieldDefaults.colors(
                  focusedBorderColor = RoyalGold,
                  unfocusedBorderColor = RoyalGold.copy(alpha = 0.45f),
                ),
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("a9x_decoder_password_input"),
              )
              Button(
                onClick = {
                  AppSoundEngine.playButtonClick(context)
                  onSubmitPassword(passwordInput)
                },
                enabled = !state.isDecoding && passwordInput.isNotBlank(),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                  containerColor = RoyalGold,
                  contentColor = Color(0xFF1A1202),
                ),
                modifier = Modifier
                  .fillMaxWidth()
                  .defaultMinSize(minHeight = 48.dp)
                  .testTag("a9x_decoder_unlock_btn"),
              ) {
                Icon(
                  imageVector = AppIcons.Key,
                  contentDescription = null,
                  modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  text = stringResource(R.string.a9x_decoder_decode_button),
                  style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.ExtraBold),
                )
              }
            }
          }
        }

        // Error Banner
        AnimatedVisibility(visible = !state.error.isNullOrBlank()) {
          Surface(
            color = SignalCrimson.copy(alpha = 0.14f),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, SignalCrimson.copy(alpha = 0.58f)),
            modifier = Modifier
              .fillMaxWidth()
              .testTag("a9x_decoder_error_banner"),
          ) {
            Row(
              modifier = Modifier.padding(10.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(
                imageVector = AppIcons.ErrorOutline,
                contentDescription = null,
                tint = SignalCrimson,
                modifier = Modifier.size(18.dp),
              )
              Text(
                text = state.error.orEmpty(),
                style = MaterialTheme.typography.labelMedium,
                color = SignalCrimson,
              )
            }
          }
        }

        // Decoded Output Card
        AnimatedVisibility(visible = state.hasDecodedOutput) {
          Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            // File transformation summary: main.A9X -> main.py
            Surface(
              color = NeonEmerald.copy(alpha = 0.10f),
              shape = RoundedCornerShape(14.dp),
              border = BorderStroke(1.1.dp, NeonEmerald.copy(alpha = 0.52f)),
              modifier = Modifier
                .fillMaxWidth()
                .testTag("a9x_decoder_result_card"),
            ) {
              Column(
                modifier = Modifier
                  .fillMaxWidth()
                  .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Row(
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                  Icon(
                    imageVector = Icons.Default.CheckCircle,
                    contentDescription = null,
                    tint = NeonEmerald,
                    modifier = Modifier.size(16.dp),
                  )
                  Text(
                    text = state.detectedFormat.ifBlank { "A9X Decoded" },
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.ExtraBold),
                    color = NeonEmerald,
                  )
                  if (state.layersUnwrapped > 1) {
                    Text(
                      text = "· ${state.layersUnwrapped} layers",
                      style = MaterialTheme.typography.labelSmall,
                      color = ElectricCyan,
                    )
                  }
                  if (state.wasExpired) {
                    Text(
                      text = "· Expired Recovered",
                      style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                      color = ImperialGoldBright,
                    )
                  }
                }

                // Visual mapping pill: main.A9X -> main.py
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                  Surface(
                    color = Color(0xFF101829),
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(0.8.dp, ElectricCyan.copy(alpha = 0.35f)),
                    modifier = Modifier.weight(1f),
                  ) {
                    Text(
                      text = state.importedFileName,
                      fontFamily = JetBrainsMonoFamily,
                      fontSize = 11.sp,
                      color = MaterialTheme.colorScheme.onSurfaceVariant,
                      maxLines = 1,
                      overflow = TextOverflow.Ellipsis,
                      modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                    )
                  }
                  Text(
                    text = "→",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Black),
                    color = NeonEmerald,
                  )
                  Surface(
                    color = NeonEmerald.copy(alpha = 0.16f),
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, NeonEmerald.copy(alpha = 0.65f)),
                    modifier = Modifier.weight(1f),
                  ) {
                    Text(
                      text = state.decodedFileName,
                      fontFamily = JetBrainsMonoFamily,
                      fontSize = 11.5.sp,
                      fontWeight = FontWeight.Bold,
                      color = NeonEmerald,
                      maxLines = 1,
                      overflow = TextOverflow.Ellipsis,
                      modifier = Modifier
                        .padding(horizontal = 8.dp, vertical = 6.dp)
                        .testTag("a9x_decoder_output_filename"),
                    )
                  }
                }

                Text(
                  text = "${formatDecodedBytes(state.importedSizeBytes)} encrypted → ${formatDecodedBytes(state.decodedRawBytes.size)} original (${state.decodedMimeType})",
                  fontFamily = JetBrainsMonoFamily,
                  fontSize = 10.sp,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }

            // Monospace Source Preview (for .py / text files)
            if (state.isTextPreviewable && state.decodedTextPreview.isNotEmpty()) {
              val lineCount = remember(state.decodedTextPreview) {
                state.decodedTextPreview.count { it == '\n' } + 1
              }
              Surface(
                color = Color(0xFF060A14),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, ElectricCyan.copy(alpha = 0.32f)),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                  Row(
                    modifier = Modifier
                      .fillMaxWidth()
                      .background(Color(0xFF0D1526))
                      .padding(start = 10.dp, end = 4.dp, top = 2.dp, bottom = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Text(
                      text = "${state.decodedFileName} · $lineCount lines",
                      fontFamily = JetBrainsMonoFamily,
                      fontSize = 10.5.sp,
                      fontWeight = FontWeight.Bold,
                      color = ElectricCyan,
                      maxLines = 1,
                      overflow = TextOverflow.Ellipsis,
                      modifier = Modifier.weight(1f),
                    )
                    IconButton(
                      onClick = {
                        AppSoundEngine.playButtonClick(context)
                        onCopySource()
                      },
                      modifier = Modifier
                        .size(48.dp)
                        .testTag("a9x_decoder_copy_btn"),
                    ) {
                      Icon(
                        imageVector = AppIcons.ContentCopy,
                        contentDescription = stringResource(R.string.cd_copy_decoded_source),
                        tint = ImperialGoldBright,
                        modifier = Modifier.size(18.dp),
                      )
                    }
                  }
                  Box(
                    modifier = Modifier
                      .fillMaxWidth()
                      .heightIn(min = 72.dp, max = 210.dp)
                      .verticalScroll(rememberScrollState())
                      .horizontalScroll(rememberScrollState())
                      .padding(10.dp),
                  ) {
                    Text(
                      text = state.decodedTextPreview,
                      fontFamily = JetBrainsMonoFamily,
                      fontSize = 10.5.sp,
                      lineHeight = 14.5.sp,
                      color = Color(0xFFD8F6FF),
                      modifier = Modifier.testTag("a9x_decoder_source_preview"),
                    )
                  }
                }
              }
            }

            // Export buttons: Save As (SAF) + Direct Download
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Button(
                onClick = {
                  AppSoundEngine.playButtonClick(context)
                  saveAsLauncher.launch(state.decodedFileName.ifBlank { "main.py" })
                },
                enabled = !state.isSaving,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                  containerColor = NeonEmerald,
                  contentColor = Color(0xFF041A12),
                ),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                modifier = Modifier
                  .weight(1f)
                  .defaultMinSize(minHeight = 48.dp)
                  .testTag("a9x_decoder_save_as_btn"),
              ) {
                Icon(
                  imageVector = AppIcons.ArrowDownward,
                  contentDescription = null,
                  modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  text = stringResource(R.string.a9x_decoder_save_as, state.decodedFileName.ifBlank { "file" }),
                  style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.ExtraBold),
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                )
              }

              OutlinedButton(
                onClick = {
                  AppSoundEngine.playButtonClick(context)
                  onDownloadToDownloads { suggestedName, _ ->
                    saveAsLauncher.launch(suggestedName)
                  }
                },
                enabled = !state.isSaving,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.2.dp, RoyalGold.copy(alpha = 0.72f)),
                colors = ButtonDefaults.outlinedButtonColors(
                  containerColor = RoyalGold.copy(alpha = 0.12f),
                  contentColor = ImperialGoldBright,
                ),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                modifier = Modifier
                  .defaultMinSize(minHeight = 48.dp)
                  .testTag("a9x_decoder_download_btn"),
              ) {
                Text(
                  text = stringResource(R.string.a9x_decoder_downloads_btn),
                  style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                  maxLines = 1,
                )
              }
            }
          }
        }

        // Success Banner
        AnimatedVisibility(visible = !state.successMessage.isNullOrBlank()) {
          Surface(
            color = NeonEmerald.copy(alpha = 0.14f),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, NeonEmerald.copy(alpha = 0.58f)),
            modifier = Modifier
              .fillMaxWidth()
              .testTag("a9x_decoder_success_banner"),
          ) {
            Row(
              modifier = Modifier.padding(10.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(
                imageVector = AppIcons.CloudDone,
                contentDescription = null,
                tint = NeonEmerald,
                modifier = Modifier.size(18.dp),
              )
              Text(
                text = state.successMessage.orEmpty(),
                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                color = NeonEmerald,
              )
            }
          }
        }

        Spacer(modifier = Modifier.height(2.dp))
      }
    }
  }
}

private fun formatDecodedBytes(bytes: Int): String {
  return when {
    bytes >= 1024 * 1024 -> String.format("%.2f MB", bytes / (1024.0 * 1024.0))
    bytes >= 1024 -> String.format("%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
  }
}
