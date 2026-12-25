package dev.hvpn

import java.net.InetAddress
import java.net.URI

// Same ASCII label limits and rule types as core/rules.go. Never resolve host names.
private fun ipBits(input:String):Int? {
    if(input.contains(':') && input.matches(Regex("[a-fA-F0-9:.]+")))
        return runCatching { InetAddress.getByName(input).address.size*8 }.getOrNull()?.takeIf { it==128 }
    val parts=input.split('.')
    return if(parts.size==4 && parts.all { it.toIntOrNull() in 0..255 && it.toInt().toString()==it }) 32 else null
}
private fun domain(input:String):Boolean = input.length in 1..253 && input.split('.').all {
    it.length in 1..63 && it.first()!='-' && it.last()!='-' && it.matches(Regex("[a-z0-9_-]+"))
} && !input.matches(Regex("[0-9.]+"))

fun destination(raw:String):String? {
    val text=raw.trim()
    val host=if(ipBits(text)!=null || domain(text.lowercase().removeSuffix("."))) text else runCatching {
        val uri=URI(if("://" in text) text else "https://$text")
        if(uri.rawUserInfo!=null || uri.port>65535 || uri.port==0) return null
        uri.host?.removeSurrounding("[","]")
    }.getOrNull() ?: return null
    return host.lowercase().removeSuffix(".").takeIf { domain(it) || ipBits(it)!=null }
}

fun syntax(kind:String,value:String):String? {
    val raw=value.trim().lowercase()
    val text=if(kind=="domain" || kind=="domain_suffix") raw.removeSuffix("/").removeSuffix(".") else raw
    if(kind=="geoip"||kind=="geosite") {
        return "$kind:$text".takeIf {text.matches(Regex("[a-z0-9][a-z0-9_.:@!-]{0,119}"))}
    }
    if(kind=="ip_cidr") {
        val bits=ipBits(text.substringBefore('/')) ?: return null
        val prefix=text.substringAfter('/',bits.toString()).toIntOrNull() ?: return null
        if(prefix !in 0..bits || ('/' in text && text.substringAfter('/')!=prefix.toString())) return null
        return "ip_cidr:"+text.substringBefore('/')+"/"+prefix
    }
    return if(kind in listOf("domain","domain_suffix") && domain(text)) "$kind:$text" else null
}
