package dev.hvpn

import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Build
import android.view.Window
import android.view.WindowManager.LayoutParams.FLAG_BLUR_BEHIND
import android.view.WindowManager.LayoutParams.FLAG_DIM_BEHIND
import android.view.WindowManager.LayoutParams.FLAG_SHOW_WALLPAPER
import androidx.compose.runtime.*
import java.util.function.Consumer

internal val LocalWallpaperBlur = compositionLocalOf { false }

// Android owns the wallpaper surface. No bitmap, storage permission or snapshot
// is needed, and home screen wallpaper changes appear in the same window.
@Composable
internal fun useSystemWallpaper(window: Window, radius: Int): Boolean {
    val manager = window.windowManager
    var canBlur by remember(manager) {
        mutableStateOf(Build.VERSION.SDK_INT >= 31 && manager.isCrossWindowBlurEnabled)
    }
    DisposableEffect(window) {
        val background = window.decorView.background
        val params = window.attributes
        val previousDim = params.dimAmount
        val oldTouches = Build.VERSION.SDK_INT >= 34 && params.areWallpaperTouchEventsEnabled()
        if (Build.VERSION.SDK_INT >= 34) params.setWallpaperTouchEventsEnabled(false)
        // Keep the dim layer alive at radius zero. Recreating it when the
        // slider leaves zero can leave the first blur update invisible.
        params.dimAmount = .2f
        window.addFlags(FLAG_SHOW_WALLPAPER or FLAG_DIM_BEHIND)
        window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))

        // Power saving and display changes can turn blur off while Hvpn is open.
        val listener = Consumer<Boolean> { canBlur = it }
        if (Build.VERSION.SDK_INT >= 31) manager.addCrossWindowBlurEnabledListener(listener)
        onDispose {
            if (Build.VERSION.SDK_INT >= 31) {
                manager.removeCrossWindowBlurEnabledListener(listener)
                window.attributes.setBlurBehindRadius(0)
            }
            if (Build.VERSION.SDK_INT >= 34) window.attributes.setWallpaperTouchEventsEnabled(oldTouches)
            window.setBackgroundDrawable(background)
            window.attributes.dimAmount = previousDim
            window.clearFlags(FLAG_SHOW_WALLPAPER or FLAG_DIM_BEHIND or FLAG_BLUR_BEHIND)
        }
    }
    if (Build.VERSION.SDK_INT >= 31) {
        val pixels = if (canBlur) radius else 0
        SideEffect {
            if (window.attributes.blurBehindRadius != pixels) {
                window.attributes.setBlurBehindRadius(pixels)
                if (pixels > 0) window.addFlags(FLAG_BLUR_BEHIND)
                else window.clearFlags(FLAG_BLUR_BEHIND)
            }
        }
    }
    return canBlur
}
