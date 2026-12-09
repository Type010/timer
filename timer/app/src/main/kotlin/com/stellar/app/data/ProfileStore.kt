package com.stellar.app.data

import android.content.Context
import android.util.Log
import com.stellar.app.domain.Profile
import com.stellar.app.domain.ProfileSource
import java.io.File

/** Loads encrypted built-in profiles and locally generated profiles. */
class ProfileStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("stellar_profiles", Context.MODE_PRIVATE)

    fun load(): List<Profile> {
        val out = ArrayList<Profile>()
        runCatching {
            context.assets.list("profiles")
                ?.filter { it.endsWith(".conf") }
                ?.sorted()
                ?.forEach { fileName ->
                    val text = AssetReader.read(context, "kernel_profiles/$fileName")
                        .toString(Charsets.UTF_8)
                    out.add(
                        Profile.parse(
                            fileName = fileName,
                            source = ProfileSource.BUILTIN,
                            text = text,
                        ),
                    )
                }
        }.onFailure {
            Log.e("ProfileStore", "builtin asset load failed", it)
        }

        profileDir().listFiles()
            ?.filter { it.isFile && it.name.endsWith(".conf") }
            ?.sortedBy { it.name }
            ?.forEach { file ->
                runCatching {
                    out.add(
                        Profile.parse(
                            fileName = file.name,
                            source = ProfileSource.EXTRACTED,
                            text = file.readText(),
                        ),
                    )
                }
            }
        return out
    }

    fun saveExtracted(text: String): Profile {
        val parsed = Profile.parse("pending.conf", ProfileSource.EXTRACTED, text)
        val safeRelease = parsed.release.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val fileName = "$safeRelease.conf"
        val target = File(profileDir(), fileName)
        target.parentFile?.mkdirs()
        target.writeText(parsed.toText())
        return Profile.parse(fileName, ProfileSource.EXTRACTED, text)
    }

    fun selectedFileName(): String? = prefs.getString("selected", null)

    fun select(profile: Profile?) {
        prefs.edit().apply {
            if (profile == null) remove("selected") else putString("selected", profile.fileName)
        }.apply()
    }

    fun resolveSelection(profiles: List<Profile>): Profile? {
        val selectedName = selectedFileName() ?: return null
        return profiles.firstOrNull { it.fileName == selectedName }
    }

    private fun profileDir(): File = File(context.filesDir, "profiles").apply { mkdirs() }
}
