package dev.snaprelay

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.DataInputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal object BluetoothTransport {
    // Matches mac/Bluetooth.swift: 5a11a0e0-5e1f-4b9e-9a5d-534e41505245 ("SNAPRE").
    val SERVICE_UUID: UUID = UUID.fromString("5a11a0e0-5e1f-4b9e-9a5d-534e41505245")
    private val deadlines = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }

    fun hasConnectPermission(context: Context): Boolean =
        Build.VERSION.SDK_INT < 31 ||
            context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    fun bondedDevices(context: Context): List<Pair<String, String>> {
        if (!hasConnectPermission(context)) return emptyList()
        val adapter = context.getSystemService(BluetoothManager::class.java)?.adapter ?: return emptyList()
        if (!adapter.isEnabled) return emptyList()
        return adapter.bondedDevices.orEmpty()
            .map { (it.name ?: it.address) to it.address }
            .sortedBy { it.first.lowercase() }
    }

    @SuppressLint("MissingPermission")
    fun exchange(
        context: Context,
        address: String,
        envelope: ByteArray,
        timeoutMs: Int,
        onSocket: ((BluetoothSocket?) -> Unit)? = null
    ): ByteArray {
        if (!hasConnectPermission(context)) throw IOException("缺少蓝牙连接权限")
        val adapter = context.getSystemService(BluetoothManager::class.java)?.adapter
            ?: throw IOException("设备不支持蓝牙")
        if (!adapter.isEnabled) throw IOException("蓝牙未开启")
        val device = adapter.getRemoteDevice(address)
        val startMs = android.os.SystemClock.elapsedRealtime()
        var lastError: IOException? = null
        // Allow one short retry if RFCOMM connect() hits a transient L2CAP teardown race
        // before any payload bytes are written.
        for (attempt in 0..1) {
            val remainingMs = timeoutMs - (android.os.SystemClock.elapsedRealtime() - startMs).toInt()
            if (remainingMs < 1500) break
            // Payload is already E2E encrypted and authenticated via SR1 AES-256-GCM;
            // insecure RFCOMM avoids macOS IOBluetooth secure-auth SABME stalls.
            val socket = device.createInsecureRfcommSocketToServiceRecord(SERVICE_UUID)
            onSocket?.invoke(socket)
            val armed = AtomicBoolean(true)
            val timer = deadlines.schedule({
                if (armed.compareAndSet(true, false)) runCatching { socket.close() }
            }, remainingMs.toLong(), TimeUnit.MILLISECONDS)
            var connected = false
            try {
                socket.connect()
                connected = true
                val out = socket.outputStream
                val header = ByteBuffer.allocate(4).putInt(envelope.size).array()
                out.write(header)
                var offset = 0
                while (offset < envelope.size) {
                    val count = minOf(16384, envelope.size - offset)
                    out.write(envelope, offset, count)
                    offset += count
                }
                out.flush()

                val input = DataInputStream(socket.inputStream)
                val ackLen = input.readInt()
                if (ackLen !in 1..65536) throw IOException("蓝牙响应长度无效")
                val ack = ByteArray(ackLen)
                input.readFully(ack)
                return ack
            } catch (e: IOException) {
                if (!armed.get()) throw SocketTimeoutException("蓝牙超时")
                lastError = e
                val leftMs = timeoutMs - (android.os.SystemClock.elapsedRealtime() - startMs).toInt()
                if (connected || attempt == 1 || leftMs < 2500) throw e
                runCatching { Thread.sleep(350) }
            } finally {
                timer.cancel(false)
                armed.set(false)
                onSocket?.invoke(null)
                runCatching { socket.close() }
            }
        }
        throw lastError ?: IOException("蓝牙连接失败")
    }
}
