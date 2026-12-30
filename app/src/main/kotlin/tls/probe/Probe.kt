package tls.probe

import android.app.Instrumentation
import android.net.http.HttpEngine
import android.net.http.SslError
import android.os.Bundle
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.security.Provider
import java.security.Security
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.Call
import okhttp3.Connection
import okhttp3.EventListener
import okhttp3.OkHttpClient
import okhttp3.Request
import org.conscrypt.Conscrypt

/**
 * One request in a fresh process, then the end:
 *
 *     adb shell am instrument -w -r -e client OkHttp -e tls platform -e url https://10.0.2.2:8443/ tls.probe/.Probe
 *
 * client: HttpsURLConnection, OkHttp, WebView, HttpEngine
 * tls: platform, or the Conscrypt in this app: "first" puts it at the top of the list of providers, "given" hands it to the client
 * groups: the value for the system property jdk.tls.namedGroups, left out: not set
 */
class Probe : Instrumentation() {
    private lateinit var options: Bundle
    private var page: WebView? = null
    private var loading = 0L // milliseconds until the Conscrypt in this app is ready

    override fun onCreate(arguments: Bundle) {
        super.onCreate(arguments)
        options = arguments
        start()
    }

    override fun onStart() {
        val answer = try {
            options.getString("groups")?.let { System.setProperty("jdk.tls.namedGroups", it) }
            request(options.getString("client")!!, options.getString("tls")!!, options.getString("url")!!)
        } catch (e: Throwable) {
            "FAILED " + generateSequence(e) { it.cause }.joinToString(" <- ") { "${it.javaClass.name}: ${it.message}" }
        }
        finish(0, Bundle().apply {
            putString("answer", answer.replace(Regex("\\s+"), " "))
            putString("load", loading.toString())
        })
    }

    private fun request(client: String, tls: String, url: String): String {
        if (tls == "first") Security.insertProviderAt(provider(), 1)
        return when (client) {
            "HttpsURLConnection" -> {
                if (tls == "given") HttpsURLConnection.setDefaultSSLSocketFactory(bundled())
                read(URL(url).openConnection() as HttpURLConnection)
            }
            "OkHttp" -> okHttp(OkHttpClient.Builder().apply { if (tls == "given") sslSocketFactory(bundled(), trust) }, url)
            "HttpEngine" -> read(HttpEngine.Builder(targetContext).build().openConnection(URL(url)) as HttpURLConnection)
            "WebView" -> webView(url)
            else -> error("no such client: $client")
        }
    }

    /** Android's own trust manager: network_security_config.xml still decides which authorities count. */
    private val trust by lazy {
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(null as KeyStore?) }
            .trustManagers.filterIsInstance<X509TrustManager>().single()
    }

    private fun provider(): Provider {
        val start = System.nanoTime()
        return Conscrypt.newProvider().also { loading = (System.nanoTime() - start) / 1_000_000 }
    }

    private fun bundled(): SSLSocketFactory =
        SSLContext.getInstance("TLS", provider()).apply { init(null, arrayOf(trust), null) }.socketFactory

    private fun read(connection: HttpURLConnection): String {
        connection.connectTimeout = 20_000
        connection.readTimeout = 20_000
        return "${connection.responseCode} ${connection.inputStream.bufferedReader().readText()}"
    }

    private fun okHttp(builder: OkHttpClient.Builder, url: String): String {
        var socket = ""
        val client = builder.eventListener(object : EventListener() {
            override fun connectionAcquired(call: Call, connection: Connection) {
                socket = connection.socket().javaClass.name
            }
        }).build()
        return client.newCall(Request.Builder().url(url).build()).execute().use { "${it.code} ${it.body.string()} $socket" }
    }

    private fun webView(url: String): String {
        val done = CountDownLatch(1)
        var answer = "FAILED no answer after 60 seconds"
        fun end(text: String) {
            if (done.count > 0) answer = text
            done.countDown()
        }
        runOnMainSync {
            page = WebView(targetContext).apply {
                settings.javaScriptEnabled = true
                webViewClient = object : WebViewClient() {
                    override fun onPageFinished(view: WebView, url: String) =
                        view.evaluateJavascript("document.body.innerText") { end("200 $it") }

                    override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                        if (request.isForMainFrame) end("FAILED ${error.description}")
                    }

                    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                        handler.cancel()
                        end("FAILED $error")
                    }
                }
                loadUrl(url)
            }
        }
        done.await(60, TimeUnit.SECONDS)
        return answer
    }
}
