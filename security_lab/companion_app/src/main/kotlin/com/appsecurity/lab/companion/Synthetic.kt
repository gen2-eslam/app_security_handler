package com.appsecurity.lab.companion

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Parcelable

/** A class that the protected app does not have. */
class CompanionParcel : Parcelable {
    override fun describeContents() = 0

    override fun writeToParcel(
        parcel: Parcel,
        flags: Int,
    ) = parcel.writeInt(1)

    companion object {
        @JvmField
        val CREATOR =
            object : Parcelable.Creator<CompanionParcel> {
                override fun createFromParcel(parcel: Parcel): CompanionParcel {
                    parcel.readInt()
                    return CompanionParcel()
                }

                override fun newArray(size: Int) = arrayOfNulls<CompanionParcel>(size)
            }
    }
}

/** A made-up "picture" from memory. It keeps no file. */
class SampleProvider : ContentProvider() {
    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        ParcelFileDescriptor.AutoCloseOutputStream(writer).use {
            it.write("sample picture".toByteArray())
        }
        return reader
    }

    override fun onCreate() = true

    override fun getType(uri: Uri) = "image/png"

    override fun query(
        uri: Uri,
        columns: Array<String>?,
        where: String?,
        values: Array<String>?,
        order: String?,
    ): Cursor? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        where: String?,
        values: Array<String>?,
    ) = 0

    override fun update(
        uri: Uri,
        content: ContentValues?,
        where: String?,
        values: Array<String>?,
    ) = 0
}
