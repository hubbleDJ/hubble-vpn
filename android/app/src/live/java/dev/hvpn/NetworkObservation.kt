package dev.hvpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address

@Suppress("DEPRECATION")
private fun ssid(context:Context):String = runCatching {
    context.applicationContext.getSystemService(WifiManager::class.java)?.connectionInfo?.ssid
        ?.takeUnless { it==WifiManager.UNKNOWN_SSID }?.removeSurrounding("\"")
        ?.takeIf { it.toByteArray().size<=32 && it.none { c->c in "\u0000\r\n" } }
}.getOrNull().orEmpty()

// BSSID identifies an access point, not the gateway. Android Q restricts /proc/net.
private fun gatewayMac(ip:String,iface:String?):String {
    if(Build.VERSION.SDK_INT>=29 || iface==null)return ""
    return runCatching {
        File("/proc/net/arp").useLines { rows->
            rows.map { it.trim().split(Regex("\\s+")) }.firstOrNull {
                it.size>=6 && it[0]==ip && it[5]==iface &&
                    it[2].removePrefix("0x").toInt(16) and 2 != 0 &&
                    it[3].matches(Regex("[0-9a-f][02468ace](:[0-9a-f]{2}){5}")) && it[3]!="00:00:00:00:00:00"
            }?.get(3)
        }
    }.getOrNull().orEmpty()
}

internal fun Engine.currentNetwork(context:Context,rules:List<NetworkFilter>?):KnownNetwork? {
    val cm=context.getSystemService(ConnectivityManager::class.java)
    val network=cm.activeNetwork ?: return null
    val caps=cm.getNetworkCapabilities(network) ?: return null
    val wifi=caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
        !(wifi || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)))return KnownNetwork()
    val link=cm.getLinkProperties(network) ?: return null
    if(link.routes.isEmpty())return null
    val base=KnownNetwork(ssid=if(wifi && (rules==null || rules.any { it.network.ssid.isNotEmpty() }))ssid(context) else "")
    val gateway=link.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway ?: return base
    if(!gateway.isSiteLocalAddress)return base
    val ip=gateway.hostAddress ?: return base
    val n=base.copy(mac=gatewayMac(ip,link.interfaceName))
    val subnet=link.routes.filter { it.gateway?.isAnyLocalAddress!=false && it.matches(gateway) && it.destination.prefixLength in 8..30 }
        .maxByOrNull { it.destination.prefixLength }?.destination ?: return n
    val current=n.copy(gateway=ip,subnet=(subnet.address.hostAddress ?: return n)+"/"+subnet.prefixLength)
    if(rules!=null && rules.none { it.network.certificate.isNotEmpty() && it.network.matchesLink(current) })return current
    val cert=call("router-certificate",JSONObject().put("host",ip+"|"+current.subnet)).optString("RouterCertificate")
    return current.copy(certificate=cert).takeIf { cm.activeNetwork==network }
}
