package com.maplesu.core.ui.util

import android.os.Parcel
import android.os.Parcelable
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import com.maplesu.core.ui.screen.flash.FlashIt
import com.maplesu.core.ui.screen.modulerepo.RepoModuleArg
import com.maplesu.core.ui.viewmodel.TemplateViewModel

object FlashItSerializer : BaseParcelableSerializer<FlashIt>(FlashIt::class.java) {
    override fun writeParcel(parcel: Parcel, value: FlashIt) {
        parcel.writeParcelable(value, 0)
    }

    @Suppress("DEPRECATION")
    override fun readParcel(parcel: Parcel): FlashIt =
        requireNotNull(parcel.readParcelable<FlashIt>(FlashIt::class.java.classLoader))
}
object RepoModuleArgSerializer : BaseParcelableSerializer<RepoModuleArg>(RepoModuleArg::class.java)
object TemplateInfoSerializer : BaseParcelableSerializer<TemplateViewModel.TemplateInfo>(TemplateViewModel.TemplateInfo::class.java)

open class BaseParcelableSerializer<T : Parcelable>(
    private val clazz: Class<T>
) : KSerializer<T> {

    private val delegate = ByteArraySerializer()
    override val descriptor = delegate.descriptor

    private val creator: Parcelable.Creator<T> by lazy {
        @Suppress("UNCHECKED_CAST")
        clazz.getField("CREATOR").get(null) as Parcelable.Creator<T>
    }

    protected open fun writeParcel(parcel: Parcel, value: T) = value.writeToParcel(parcel, 0)

    protected open fun readParcel(parcel: Parcel): T = creator.createFromParcel(parcel)

    override fun serialize(encoder: Encoder, value: T) {
        val parcel = Parcel.obtain()
        try {
            writeParcel(parcel, value)
            val bytes = parcel.marshall()
            encoder.encodeSerializableValue(delegate, bytes)
        } finally {
            parcel.recycle()
        }
    }

    override fun deserialize(decoder: Decoder): T {
        val bytes = decoder.decodeSerializableValue(delegate)
        val parcel = Parcel.obtain()
        try {
            parcel.unmarshall(bytes, 0, bytes.size)
            parcel.setDataPosition(0)
            return readParcel(parcel)
        } finally {
            parcel.recycle()
        }
    }
}
