package dev.hvpn

// In-memory only. A status poll is not an IP measurement.
data class SessionStats(
    val node:String?=null, val started:Long=0, val changed:Long=0, val switches:Int=0,
    val lastIP:String?=null, val firstIPAt:Long=0, val lastIPAt:Long=0, val ipChanges:Int=0
) {
    val averageSeconds get()=if(switches>0)(changed-started).coerceAtLeast(0)/switches/1000 else null
    val observationSeconds get()=(lastIPAt-firstIPAt).coerceAtLeast(0)/1000

    fun observe(active:String?,since:Long,checkIP:Boolean,ip:String?,at:Long):SessionStats {
        val session=when {
            active==null || node==active -> this
            node==null -> copy(node=active,started=since)
            else -> copy(node=active,changed=since,switches=switches+1)
        }
        if(!checkIP)return session.copy(lastIP=null,firstIPAt=0,lastIPAt=0,ipChanges=0)
        if(ip.isNullOrBlank() || at<=lastIPAt)return session
        return session.copy(lastIP=ip,firstIPAt=if(lastIP==null)at else firstIPAt,lastIPAt=at,
            ipChanges=ipChanges+if(lastIP!=null && lastIP!=ip)1 else 0)
    }
}

internal fun Long.elapsedLabel()=when {
    this<60 -> "$this с"
    this<3600 -> "${this/60} мин ${this%60} с"
    else -> "${this/3600} ч ${this/60%60} мин"
}

// A large subscription must not displace the history of user commands.
internal fun List<Event>.boundedHistory():List<Event> {
    var commands=0
    var checks=0
    return filter { if(it.measurement) ++checks<=200 else ++commands<=100 }
}
