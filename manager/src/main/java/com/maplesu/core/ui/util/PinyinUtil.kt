package com.maplesu.core.ui.util

import android.icu.text.Transliterator

object PinyinUtil {

    private const val MAX_CACHE_ENTRIES = 2048
    private const val MAX_CACHED_KEY_LENGTH = 256

    private val transliterator: Transliterator by lazy {
        Transliterator.getInstance("Han-Latin; Latin-ASCII; Lower")
    }

    private val cache = object : LinkedHashMap<String, String>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean =
            size > MAX_CACHE_ENTRIES
    }

    @Synchronized
    fun toPinyin(input: String): String {
        if (input.isEmpty()) return ""
        if (input.length <= MAX_CACHED_KEY_LENGTH) {
            cache[input]?.let { return it }
        }
        val converted = transliterator.transliterate(input).replace(" ", "")
        if (input.length <= MAX_CACHED_KEY_LENGTH) {
            cache[input] = converted
        }
        return converted
    }
}
