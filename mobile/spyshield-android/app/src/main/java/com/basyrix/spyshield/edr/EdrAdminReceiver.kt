package com.basyrix.spyshield.edr

import android.app.admin.DeviceAdminReceiver

/**
 * Device Admin, granted by the person from the device screen, is what lets `lock` lock the screen.
 * Nothing here is granted silently: the only route is the system's own "activate" screen.
 */
class EdrAdminReceiver : DeviceAdminReceiver()
