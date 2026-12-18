package com.apkpatcher.data.local

import androidx.room.TypeConverter
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.lang.reflect.Type
import java.util.Date

public class Converters {  // <-- ADD public
    private val gson = Gson()
    private val listType: Type = object : TypeToken<List<String>>() {}.type

    @TypeConverter
    fun fromStringList(value: String?): List<String> = value?.let { gson.fromJson(it, listType) } ?: emptyList()

    @TypeConverter
    fun toStringList(list: List<String>?): String = gson.toJson(list)

    @TypeConverter
    fun fromTimestamp(value: Long?): Date? = value?.let { Date(it) }

    @TypeConverter
    fun dateToTimestamp(date: Date?): Long? = date?.time
}
