/*
 * Copyright 2026 RethinkDNS and its authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 */
package com.celzero.bravedns.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.unmockkAll
import io.mockk.verify
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28])
class NetworkLifecycleObserverTest {

    private lateinit var context: Context
    private lateinit var cm: ConnectivityManager
    private lateinit var listener: NetworkLifecycleObserver.Listener

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        cm = mockk(relaxed = true)
        listener = mockk(relaxed = true)

        every { context.applicationContext } returns context
        every { context.getSystemService(Context.CONNECTIVITY_SERVICE) } returns cm
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } just Runs
        every { cm.unregisterNetworkCallback(any<ConnectivityManager.NetworkCallback>()) } just Runs
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    private fun newObserver(): NetworkLifecycleObserver {
        return NetworkLifecycleObserver(context, listener)
    }

    private fun mockNetwork(handle: Long): Network {
        val network = mockk<Network>()
        every { network.networkHandle } returns handle
        return network
    }

    /**
     * Captures every callback registered via registerNetworkCallback into the returned
     * list. Registration order in start() is WiFi first, Cellular second, so the first
     * element is the WiFi callback and the second is the Cellular callback.
     */
    private fun captureCallbacks(): MutableList<ConnectivityManager.NetworkCallback> {
        val list = mutableListOf<ConnectivityManager.NetworkCallback>()
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), capture(list))
        } just Runs
        return list
    }

    @Test
    fun `start registers wifi and cellular network callbacks`() {
        captureCallbacks()
        val observer = newObserver()

        val started = observer.start()

        assertTrue(started)
        verify(exactly = 2) {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        }
    }

    @Test
    fun `start returns true and is idempotent when already started`() {
        captureCallbacks()
        val observer = newObserver()

        assertTrue(observer.start())
        // second start must not register more callbacks
        assertTrue(observer.start())
        verify(exactly = 2) {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        }
    }

    @Test
    fun `start returns false when connectivity manager is unavailable`() {
        every { context.getSystemService(Context.CONNECTIVITY_SERVICE) } returns null
        val observer = newObserver()

        val started = observer.start()

        assertFalse(started)
        verify(exactly = 0) {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        }
    }

    @Test
    fun `start returns false when registerNetworkCallback throws`() {
        captureCallbacks()
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } throws SecurityException("not allowed")
        val observer = newObserver()

        assertFalse(observer.start())
    }

    @Test
    fun `start succeeds cellular-only when wifi registration throws`() {
        var callCount = 0
        var cellularCallback: ConnectivityManager.NetworkCallback? = null
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } answers {
            callCount++
            if (callCount == 1) {
                throw SecurityException("wifi not allowed")
            } else {
                cellularCallback = secondArg<ConnectivityManager.NetworkCallback>()
            }
        }
        val observer = newObserver()

        val started = observer.start()

        // WiFi registration failed but Cellular succeeded: start() reports success so
        // cellular-only observation is not lost.
        assertTrue(started)
        assertEquals(2, callCount)
        val network = mockNetwork(7L)
        cellularCallback!!.onAvailable(network)
        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_ADDED, null)
        }
    }

    @Test
    fun `start rolls back wifi and returns false when cellular registration throws`() {
        var callCount = 0
        var wifiCallback: ConnectivityManager.NetworkCallback? = null
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } answers {
            callCount++
            if (callCount == 1) {
                wifiCallback = secondArg<ConnectivityManager.NetworkCallback>()
            } else {
                throw SecurityException("cellular not allowed")
            }
        }
        val observer = newObserver()

        val started = observer.start()

        // Cellular failed after WiFi succeeded: start() stays atomic, rolling back WiFi.
        assertFalse(started)
        assertEquals(2, callCount)
        assertNotNull(wifiCallback)
        verify(exactly = 1) { cm.unregisterNetworkCallback(wifiCallback!!) }
    }

    @Test
    fun `stop unregisters both callbacks when started`() {
        val list = captureCallbacks()
        val observer = newObserver()
        observer.start()

        observer.stop()

        assertEquals(2, list.size)
        verify(exactly = 1) { cm.unregisterNetworkCallback(list[0]) }
        verify(exactly = 1) { cm.unregisterNetworkCallback(list[1]) }
    }

    @Test
    fun `stop is a no-op when not started`() {
        val observer = newObserver()

        observer.stop() // should not throw

        verify(exactly = 0) { cm.unregisterNetworkCallback(any<ConnectivityManager.NetworkCallback>()) }
    }

    @Test
    fun `stop is idempotent`() {
        captureCallbacks()
        val observer = newObserver()
        observer.start()

        observer.stop()
        observer.stop()

        verify(exactly = 2) { cm.unregisterNetworkCallback(any<ConnectivityManager.NetworkCallback>()) }
    }

    @Test
    fun `wifi onAvailable is forwarded as NETWORK_ADDED with null ssid when transport unknown`() {
        val list = captureCallbacks()
        newObserver().start()
        val network = mockNetwork(11L)
        val wifiCallback = list[0]

        wifiCallback.onAvailable(network)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_ADDED, null)
        }
    }

    @Test
    fun `wifi onLost is forwarded as NETWORK_LOST`() {
        val list = captureCallbacks()
        newObserver().start()
        val network = mockNetwork(22L)
        val wifiCallback = list[0]

        wifiCallback.onLost(network)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_LOST, null)
        }
    }

    @Test
    fun `wifi onCapabilitiesChanged resolves ssid via wifi manager on pre-S`() {
        val list = captureCallbacks()
        val observer = newObserver()
        assertTrue(observer.start())

        // pre-S (sdk 28) resolves SSID through WifiManager#connectionInfo, which is read
        // when the callback fires, so the dependency is stubbed after start().
        val wifiInfo = mockk<WifiInfo>()
        every { wifiInfo.ssid } returns "\"MyWifi\""
        val wm = mockk<WifiManager>()
        every { wm.connectionInfo } returns wifiInfo
        every { context.applicationContext.getSystemService(Context.WIFI_SERVICE) } returns wm

        val network = mockNetwork(33L)
        val cap = mockk<NetworkCapabilities>()
        every { cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) } returns true
        val wifiCallback = list[0]

        wifiCallback.onCapabilitiesChanged(network, cap)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.CAPABILITY_CHANGE, "MyWifi")
        }
    }

    @Test
    fun `wifi onCapabilitiesChanged forwards null ssid when transport is not wifi`() {
        val list = captureCallbacks()
        newObserver().start()
        val network = mockNetwork(44L)
        // relaxed so transportLabel()'s CELLULAR probe returns a default instead of throwing
        val cap = mockk<NetworkCapabilities>(relaxed = true)
        every { cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) } returns false
        val wifiCallback = list[0]

        wifiCallback.onCapabilitiesChanged(network, cap)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.CAPABILITY_CHANGE, null)
        }
    }

    @Test
    fun `wifi onLinkPropertiesChanged is forwarded as LINK_PROPERTY_CHANGE`() {
        val list = captureCallbacks()
        newObserver().start()
        val network = mockNetwork(55L)
        val lp = mockk<LinkProperties>(relaxed = true)
        val wifiCallback = list[0]

        wifiCallback.onLinkPropertiesChanged(network, lp)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.LINK_PROPERTY_CHANGE, null)
        }
    }

    @Test
    fun `cellular onAvailable is forwarded with null ssid`() {
        val list = captureCallbacks()
        newObserver().start()
        val network = mockNetwork(66L)
        val cellularCallback = list[1]

        cellularCallback.onAvailable(network)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_ADDED, null)
        }
    }

    @Test
    fun `cellular onCapabilitiesChanged is forwarded with null ssid`() {
        val list = captureCallbacks()
        newObserver().start()
        val network = mockNetwork(77L)
        val cap = mockk<NetworkCapabilities>(relaxed = true)
        val cellularCallback = list[1]

        cellularCallback.onCapabilitiesChanged(network, cap)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.CAPABILITY_CHANGE, null)
        }
    }

    @Test
    fun `callbacks delivered after stop are not forwarded`() {
        val list = captureCallbacks()
        val observer = newObserver()
        assertTrue(observer.start())
        val network = mockNetwork(88L)
        val wifiCallback = list[0]
        val cap = mockk<NetworkCapabilities>(relaxed = true)

        observer.stop()

        // unregisterNetworkCallback does not synchronously cancel in-flight callbacks;
        // the stopped-guard in dispatch() must drop anything delivered after stop().
        wifiCallback.onAvailable(network)
        wifiCallback.onCapabilitiesChanged(network, cap)
        wifiCallback.onLinkPropertiesChanged(network, mockk(relaxed = true))
        wifiCallback.onLost(network)

        verify(exactly = 0) {
            listener.onNetworkEvent(network, any(), any())
        }
    }

    @Test
    fun `start re-enables forwarding after a stop`() {
        val list = captureCallbacks()
        val observer = newObserver()
        assertTrue(observer.start())
        observer.stop()
        // second start() registers two fresh callbacks (indices 2 and 3) and must
        // reset the stopped-guard so the new callbacks are forwarded again.
        assertTrue(observer.start())

        val network = mockNetwork(99L)
        val newCellularCallback = list[3]

        newCellularCallback.onAvailable(network)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_ADDED, null)
        }
    }

    @Test
    fun `wifi onLost does not query capabilities for ssid resolution`() {
        val list = captureCallbacks()
        val observer = newObserver()
        assertTrue(observer.start())
        val network = mockNetwork(101L)
        val wifiCallback = list[0]

        wifiCallback.onLost(network)

        // NETWORK_LOST must still be forwarded with a null SSID ...
        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_LOST, null)
        }
        // ... but must not trigger a capabilities IPC against the (now dead) network.
        verify(exactly = 0) { cm.getNetworkCapabilities(network) }
    }

    @Test
    fun `wifi onAvailable handles SecurityException from getNetworkCapabilities without crashing`() {
        val list = captureCallbacks()
        val observer = newObserver()
        assertTrue(observer.start())
        val network = mockNetwork(102L)
        val wifiCallback = list[0]
        every { cm.getNetworkCapabilities(network) } throws
            SecurityException("Package android does not belong to 10311")

        wifiCallback.onAvailable(network)

        verify(exactly = 1) {
            listener.onNetworkEvent(network, NetworkLifecycleObserver.EventType.NETWORK_ADDED, null)
        }
    }

    @Test
    fun `event type enum exposes the four lifecycle events`() {
        val values = NetworkLifecycleObserver.EventType.values().map { it.name }.toSet()
        val expected = setOf("NETWORK_ADDED", "NETWORK_LOST", "CAPABILITY_CHANGE", "LINK_PROPERTY_CHANGE")
        assertEquals(expected, values)
    }

    private class FakeRetryScheduler : NetworkLifecycleObserver.RetryScheduler {
        val scheduled = mutableListOf<Pair<Long, Runnable>>()
        val cancelled = mutableListOf<Runnable>()

        override fun schedule(delayMs: Long, task: Runnable) {
            scheduled.add(delayMs to task)
        }

        override fun cancel(task: Runnable) {
            cancelled.add(task)
            scheduled.removeAll { it.second === task }
        }

        fun runNext(): Long? {
            if (scheduled.isEmpty()) return null
            val (delay, task) = scheduled.removeAt(0)
            task.run()
            return delay
        }
    }

    @Test
    fun `start retries transiently failing cellular registration with backoff and succeeds`() {
        val scheduler = FakeRetryScheduler()
        var nowMs = 1_000L
        val delays = longArrayOf(500L, 1_000L, 2_000L)
        val observer = NetworkLifecycleObserver(
            context = context,
            listener = listener,
            retryScheduler = scheduler,
            clockMs = { nowMs },
            retryDelaysMs = delays,
            maxRetryWindowMs = 10_000L
        )
        var attempts = 0
        val captured = mutableListOf<ConnectivityManager.NetworkCallback>()
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } answers {
            attempts++
            // First two cellular attempts fail (calls 2 and 4); third succeeds (calls 5 and 6).
            if (attempts == 2 || attempts == 4) {
                throw SecurityException("transient binder failure")
            }
            captured.add(secondArg())
        }

        assertFalse(observer.start())
        assertEquals(1, scheduler.scheduled.size)
        assertEquals(500L, scheduler.scheduled[0].first)
        // WiFi registered during attempt 1 was rolled back.
        verify(exactly = 1) { cm.unregisterNetworkCallback(captured[0]) }

        nowMs += 500L
        assertEquals(500L, scheduler.runNext())
        assertEquals(1, scheduler.scheduled.size)
        assertEquals(1_000L, scheduler.scheduled[0].first)
        // WiFi registered during attempt 2 was rolled back.
        verify(exactly = 1) { cm.unregisterNetworkCallback(captured[1]) }

        nowMs += 1_000L
        assertEquals(1_000L, scheduler.runNext())
        assertTrue(scheduler.scheduled.isEmpty())

        val net = mockNetwork(201L)
        captured.last().onAvailable(net)
        verify(exactly = 1) {
            listener.onNetworkEvent(net, NetworkLifecycleObserver.EventType.NETWORK_ADDED, null)
        }
    }

    @Test
    fun `start retries transiently failing wifi registration while keeping cellular active`() {
        val scheduler = FakeRetryScheduler()
        var nowMs = 5_000L
        val observer = NetworkLifecycleObserver(
            context = context,
            listener = listener,
            retryScheduler = scheduler,
            clockMs = { nowMs },
            retryDelaysMs = longArrayOf(500L, 1_000L),
            maxRetryWindowMs = 10_000L
        )
        var callCount = 0
        val registered = mutableListOf<ConnectivityManager.NetworkCallback>()
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } answers {
            callCount++
            if (callCount == 1) {
                throw SecurityException("wifi transient error")
            }
            registered.add(secondArg())
        }

        assertTrue(observer.start())
        assertEquals(1, registered.size) // cellular only
        assertEquals(1, scheduler.scheduled.size)
        assertEquals(500L, scheduler.scheduled[0].first)

        nowMs += 500L
        scheduler.runNext()
        assertTrue(scheduler.scheduled.isEmpty())
        assertEquals(2, registered.size) // cellular + retried wifi
        verify(exactly = 0) { cm.unregisterNetworkCallback(any<ConnectivityManager.NetworkCallback>()) }

        val wifiNet = mockNetwork(202L)
        val cap = mockk<NetworkCapabilities>()
        every { cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) } returns true
        registered[1].onCapabilitiesChanged(wifiNet, cap)
        verify(exactly = 1) {
            listener.onNetworkEvent(wifiNet, NetworkLifecycleObserver.EventType.CAPABILITY_CHANGE, null)
        }
    }

    @Test
    fun `start stops retrying after max attempts are exhausted`() {
        val scheduler = FakeRetryScheduler()
        var nowMs = 100L
        val observer = NetworkLifecycleObserver(
            context = context,
            listener = listener,
            retryScheduler = scheduler,
            clockMs = { nowMs },
            retryDelaysMs = longArrayOf(500L, 1_000L),
            maxRetryWindowMs = 30_000L
        )
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } throws SecurityException("persistent failure")

        assertFalse(observer.start())
        assertEquals(1, scheduler.scheduled.size)

        nowMs += 500L
        assertEquals(500L, scheduler.runNext())
        assertEquals(1, scheduler.scheduled.size)
        assertEquals(1_000L, scheduler.scheduled[0].first)

        nowMs += 1_000L
        assertEquals(1_000L, scheduler.runNext())
        assertTrue(scheduler.scheduled.isEmpty())
        // Initial attempt + 2 retries, each trying wifi then cellular.
        verify(exactly = 6) {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        }
    }

    @Test
    fun `start stops retrying when monotonic retry window expires`() {
        val scheduler = FakeRetryScheduler()
        var nowMs = 1_000L
        val observer = NetworkLifecycleObserver(
            context = context,
            listener = listener,
            retryScheduler = scheduler,
            clockMs = { nowMs },
            retryDelaysMs = longArrayOf(500L, 1_000L, 2_000L, 4_000L),
            maxRetryWindowMs = 1_200L
        )
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } throws SecurityException("persistent failure")

        assertFalse(observer.start())
        assertEquals(500L, scheduler.scheduled[0].first)

        // Jump past the monotonic deadline before the retry fires.
        nowMs = 2_500L
        scheduler.runNext()
        assertTrue(scheduler.scheduled.isEmpty())
        // Only the initial attempt (wifi + cellular) should have executed.
        verify(exactly = 2) {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        }
    }

    @Test
    fun `stop cancels pending retry and drops stale retry task`() {
        val scheduler = FakeRetryScheduler()
        var nowMs = 0L
        val observer = NetworkLifecycleObserver(
            context = context,
            listener = listener,
            retryScheduler = scheduler,
            clockMs = { nowMs },
            retryDelaysMs = longArrayOf(500L, 1_000L),
            maxRetryWindowMs = 10_000L
        )
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } throws SecurityException("transient failure")

        assertFalse(observer.start())
        assertEquals(1, scheduler.scheduled.size)
        val staleTask = scheduler.scheduled[0].second

        observer.stop()
        assertTrue(scheduler.scheduled.isEmpty())
        assertEquals(1, scheduler.cancelled.size)

        // Even if the cancelled task was already in flight, it must not re-register.
        nowMs = 500L
        staleTask.run()
        verify(exactly = 2) {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        }
    }

    @Test
    fun `start resets retry budget after stop`() {
        val scheduler = FakeRetryScheduler()
        var nowMs = 0L
        val observer = NetworkLifecycleObserver(
            context = context,
            listener = listener,
            retryScheduler = scheduler,
            clockMs = { nowMs },
            retryDelaysMs = longArrayOf(500L),
            maxRetryWindowMs = 10_000L
        )
        every {
            cm.registerNetworkCallback(any<NetworkRequest>(), any<ConnectivityManager.NetworkCallback>())
        } throws SecurityException("transient failure")

        assertFalse(observer.start())
        nowMs = 500L
        scheduler.runNext()
        assertTrue(scheduler.scheduled.isEmpty()) // exhausted

        observer.stop()
        assertFalse(observer.start())
        assertEquals(1, scheduler.scheduled.size)
        assertEquals(500L, scheduler.scheduled[0].first)
    }
}
