// SPDX-License-Identifier: MIT
// Bangle.js 2 local-only consent rehearsal. No sensors, storage or network.
(function () {
  var duration = 120000;
  var deadline = 0;
  var timer;
  var removed = false;
  var notice = "Sharing is OFF";

  function cancelTimer() {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  }
  function stop(message) {
    cancelTimer();
    deadline = 0;
    notice = message;
  }
  function draw() {
    if (removed) return;
    var remaining = deadline - Date.now();
    if (deadline && remaining <= 0) stop("Rehearsal expired");
    var active = deadline !== 0;
    g.reset().clear();
    g.setFont("6x8", 2).setFontAlign(0, 0);
    g.drawString("Shield Demo", 88, 12);
    g.setFont("6x8", 1);
    g.drawString("LOCAL ONLY - no location", 88, 30);
    g.setFont("6x8", 2);
    g.setFont("6x8", active ? 2 : 1);
    g.drawString(active ? "REHEARSAL ON" : notice, 88, 54);
    g.setFont("6x8", 1);
    g.drawString("Audience: Demo family", 88, 76);
    g.drawString("Purpose: Practice check-in", 88, 89);
    g.drawString(active ? Math.ceil((deadline-Date.now()) / 1000) + " sec left" : "Nothing will be shared", 88, 104);
    g.drawRect(8, 117, 167, 158);
    g.setFont("6x8", 2);
    g.drawString(active ? "STOP" : "START DEMO", 88, 137);
    g.setFont("6x8", 1);
    g.drawString("Side button: exit", 88, 169);
  }
  function tick() {
    timer = undefined;
    if (removed) return;
    draw();
    if (deadline) timer = setTimeout(tick, Math.min(1000, Math.max(1, deadline - Date.now())));
  }
  function start() {
    if (removed || deadline || Bangle.isLocked() || !Bangle.isLCDOn()) return;
    // Explicit tap in the Start button, while visible and unlocked.
    deadline = Date.now() + duration;
    tick();
  }
  function touch(button, point) {
    if (removed || !point || point.x < 8 || point.x > 167 || point.y < 117 || point.y > 158) return;
    if (deadline) {
      stop("Stopped");
      draw();
    } else start();
  }
  function lock(locked) {
    if (locked && deadline) {
      stop("Stopped on lock");
      draw();
    }
  }
  function lcdPower(on) {
    if (!on && deadline) stop("Stopped on screen off");
    if (on) draw();
  }
  function remove() {
    removed = true;
    stop("Stopped");
    Bangle.removeListener("lock", lock);
    Bangle.removeListener("lcdPower", lcdPower);
  }
  Bangle.setUI({mode:"custom",touch:touch,btn:function () {
    stop("Stopped");
    Bangle.showLauncher();
  },remove:remove});
  Bangle.on("lock", lock);
  Bangle.on("lcdPower", lcdPower);
  draw();
})();
