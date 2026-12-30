package dev.hvpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONObject
import java.net.Inet4Address

// Hubble's UID is excluded from its own VPN. Only use the physical default
// and its on-link router. Neither SSID access nor location permission is needed.
internal fun Engine.homeIdentity(context:Context,rules:List<String>?):String? {
    val cm=context.getSystemService(ConnectivityManager::class.java)
    val network=cm.activeNetwork ?: return null
    val caps=cm.getNetworkCapabilities(network) ?: return null
    if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
        !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
          caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) return ""
    val link=cm.getLinkProperties(network) ?: return null
    if(link.routes.isEmpty())return null
    val gateway=link.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway ?: return ""
    if(!gateway.isSiteLocalAddress)return ""
    val subnet=link.routes.filter { it.gateway?.isAnyLocalAddress!=false && it.matches(gateway) && it.destination.prefixLength in 8..30 }
        .maxByOrNull { it.destination.prefixLength }?.destination ?: return ""
    val key=(gateway.hostAddress ?: return "")+"|"+(subnet.address.hostAddress ?: return "")+"/"+subnet.prefixLength
    if(rules!=null && rules.none { it.substringAfter('|').startsWith(key+"|") })return ""
    val identity=call("home-network",JSONObject().put("host",key)).optString("HomeIdentity")
    return identity.takeIf { cm.activeNetwork==network }
}
