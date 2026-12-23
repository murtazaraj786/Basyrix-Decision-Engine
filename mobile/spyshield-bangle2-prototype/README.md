# Shield Bangle.js 2 local consent rehearsal

Development-only prototype, MIT-licensed source. It draws a local screen and a synthetic named audience and purpose; it does not collect, send or persist any data. It is not a tracking app, firmware, emergency device or validated integration. State starts off; a deliberate wearer tap starts the two-minute rehearsal. Stop, lock, display off, side-button exit and app removal cancel the timer. If the watch suspends execution, expiry is checked on the next callback. No system settings or boot hooks are changed.

## Test locally

`node --test app.test.mjs` (Node 24). These are mocked API tests, not physical device or emulator tests.

## Physical smoke test (after obtaining a watch)

- Use a charged Bangle.js 2 with supported Espruino firmware (2v22 or later for custom UI cleanup; check vendor documentation). Do not update firmware just for this rehearsal.
- Read the official [Bangle.js development guide](https://www.espruino.com/Bangle.js%20Development) and [software reference](https://www.espruino.com/ReferenceBANGLEJS2).
- On a computer with Bluetooth and a Web Bluetooth-capable browser, use the official [Espruino Web IDE](https://www.espruino.com/ide/). Connect only to your own watch with explicit approval. Load app.js in the editor and send it to RAM for this transient test, NOT to flash or boot. This developer upload uses the IDE connection; the rehearsal itself does not use Bluetooth.
- Disconnect the development connection before testing. Verify readable text, the off default, taps outside the Start button do nothing, explicit Start produces a countdown, Stop cancels and a new Start needs fresh input. Check two-minute expiry and confirm lock/display-off cancel, unlock does not resume, and side-button exit returns to the launcher.
- Reopen the transient app by uploading again; verify it starts off. Check that existing watch apps and settings remain intact.
- If the UI is unresponsive, follow Espruino's official restart instructions. Do not flash firmware or activate any GPS-sharing features.
- A future installable App Loader package requires metadata, an icon, device/version verification and review per the official [App Loader repository](https://github.com/espruino/BangleApps). This prototype is deliberately not installable, does not include a published app package and should not be submitted to the public loader yet.

Do not treat these tests as proof of a real device client, real consent authorization, connectivity or tracking. Those require independent integration and privacy/safety validation.
