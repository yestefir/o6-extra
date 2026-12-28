(function (RT, PoW) {
  "use strict";

  var TOKEN = "{{ waf.token }}";
  var DIFFICULTY = {{ waf.difficulty }};
  var MODE = "{{ waf.mode }}";
  var TARGET = "{{ waf.target }}";
  var isInitiallyVisible = (typeof document.visibilityState === "undefined" || document.visibilityState === "visible");
  var startedAt = isInitiallyVisible ? performance.now() : 0;
  var visibleAt = isInitiallyVisible ? startedAt : 0;
  var visibleMs = 0;
  var pointerEvents = 0;
  var pointerTravel = 0;
  var touchEvents = 0;
  var targetHits = 0;
  var focusChanges = 0;
  var lastPointer = null;
  var interactionMode = "";

  var retryBtn = RT.el("retry");
  var humanCheck = RT.el("human-check");
  var humanButton = RT.el("human-check-button");
  if (retryBtn) {
    retryBtn.addEventListener("click", function () { location.reload(); });
  }

  function onVisibilityChange() {
    var now = performance.now();
    if (document.visibilityState === "hidden") {
      if (visibleAt > 0) {
        visibleMs += Math.max(0, now - visibleAt);
        visibleAt = 0;
      }
    } else {
      if (visibleAt === 0) {
        visibleAt = now;
        if (!isInitiallyVisible || startedAt === 0) {
          startedAt = now;
          isInitiallyVisible = true;
        }
      }
    }
  }

  function getVisibleMs(now) {
    var total = visibleMs;
    if (visibleAt > 0) {
      total += Math.max(0, now - visibleAt);
    }
    return Math.round(total);
  }

  function capturePointer(event) {
    if (!event.isTrusted) return;
    interactionMode = event.pointerType === "touch" ? "touch" : "pointer";
    pointerEvents = Math.min(10000, pointerEvents + 1);
    if (lastPointer) {
      var dx = event.clientX - lastPointer.x;
      var dy = event.clientY - lastPointer.y;
      var distance = Math.sqrt((dx * dx) + (dy * dy));
      if (distance > 8) pointerTravel = Math.min(5, pointerTravel + (distance > 120 ? 2 : 1));
    }
    lastPointer = { x: event.clientX, y: event.clientY };
  }

  document.addEventListener("pointermove", capturePointer, { passive: true });
  document.addEventListener("pointerdown", function (event) {
    if (!event.isTrusted) return;
    interactionMode = event.pointerType === "touch" ? "touch" : "pointer";
    pointerEvents = Math.min(10000, pointerEvents + 1);
  }, { passive: true });
  document.addEventListener("mousedown", function (event) {
    if (!event.isTrusted) return;
    if (!interactionMode) interactionMode = "pointer";
    pointerEvents = Math.min(10000, pointerEvents + 1);
  }, { passive: true });
  document.addEventListener("touchstart", function (event) {
    if (!event.isTrusted) return;
    interactionMode = "touch";
    touchEvents = Math.min(100, touchEvents + 1);
  }, { passive: true });
  document.addEventListener("touchend", function (event) {
    if (!event.isTrusted) return;
    touchEvents = Math.min(100, touchEvents + 1);
  }, { passive: true });
  document.addEventListener("visibilitychange", onVisibilityChange);
  window.addEventListener("focus", function () {
    if (!interactionMode) interactionMode = "keyboard";
    focusChanges = Math.min(100, focusChanges + 1);
  }, { passive: true });
  window.addEventListener("blur", function () {
    focusChanges = Math.min(100, focusChanges + 1);
  }, { passive: true });

  var store = RT.createStore({
    status: MODE === "interactive" ? "waiting" : "solving",
    progress: MODE === "interactive" ? 0 : 1,
    message: MODE === "interactive" ? "Start the quick human verification." : "Verifying…",
    showSpinner: MODE !== "interactive",
    showRetry: false,
    retryDisabled: false,
    retryText: "Try again"
  }, function (s) {
    RT.setProgress(s.progress);
    RT.setSpinner(s.showSpinner);
    RT.setText("status", s.message);
    RT.setRetry(s.showRetry, s.retryDisabled, s.retryText);
  });

  if (MODE === "interactive" && humanCheck) humanCheck.hidden = false;

  var hasFailed = false;
  var completed = false;
  window.addEventListener("pagehide", function (event) {
    if (completed || (event && event.persisted)) return;
    try {
      fetch("/__waf/challenge", { method: "POST", keepalive: true,
        headers: { "Content-Type": "application/json", "X-WAF-Measurement": "exit" },
        body: JSON.stringify({ token: TOKEN }) }).catch(function () {});
    } catch (_) {}
  });

  function succeed() {
    completed = true;
    var box = RT.el("human-check-box");
    if (box) box.className = "check-box checked";
    var label = RT.el("human-check-label");
    if (label) label.textContent = "Verified";
    store.set({ status: "success", progress: 100, showSpinner: false, showRetry: false, message: "Verified. Redirecting…" });
  }

  async function leave() {
    var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!reducedMotion && typeof document.body.animate === "function") {
      try {
        await document.body.animate([
          { filter: "blur(0px)", opacity: 1 },
          { filter: "blur(16px)", opacity: 0 }
        ], { duration: 450, easing: "ease-in-out", fill: "forwards" }).finished;
      } catch (_) {
        // A canceled animation must still continue to the requested page.
      }
    }
    location.reload();
  }

  function fail(msg, waitSeconds) {
    hasFailed = true;
    var box = RT.el("human-check-box");
    if (box) box.className = "check-box failed";
    var label = RT.el("human-check-label");
    if (label) label.textContent = "I am human";
    if (humanButton && !(waitSeconds > 0)) humanButton.disabled = false;
    store.set({ status: "failed", showSpinner: false, showRetry: true, retryDisabled: waitSeconds > 0, retryText: waitSeconds > 0 ? "Wait (" + waitSeconds + "s)" : "Try again", message: msg || "Verification failed." });
    if (waitSeconds > 0) {
      var remaining = waitSeconds;
      var interval = setInterval(function () {
        remaining--;
        if (remaining <= 0) {
          clearInterval(interval);
          if (humanButton) humanButton.disabled = false;
          store.set({ retryDisabled: false, retryText: "Try again" });
        } else {
          store.set({ retryText: "Wait (" + remaining + "s)" });
        }
      }, 1000);
    }
  }

  // Traits that browser automation (Playwright, Puppeteer, Selenium) leaves
  // visible to the page. A patched or fully disguised browser can avoid them.
  function automated() {
    if (navigator.webdriver) return true;
    // A script that hides navigator.webdriver has to replace the native getter.
    if (Object.getOwnPropertyDescriptor(navigator, "webdriver")) return true;
    var base = window.Navigator && Object.getOwnPropertyDescriptor(window.Navigator.prototype, "webdriver");
    if (base && base.get && Function.prototype.toString.call(base.get).indexOf("[native code]") < 0) return true;
    var brands = (navigator.userAgentData && navigator.userAgentData.brands) || [];
    if (/headless|phantomjs/i.test(navigator.userAgent) || brands.some(function (b) { return /headless/i.test(b.brand); })) return true;
    // Emulated viewport: the screen is exactly the page area, yet the window has
    // a browser frame around it, which a real screen cannot hold.
    var frameWidth = window.outerWidth - window.innerWidth;
    var frameHeight = window.outerHeight - window.innerHeight;
    return !!window.screen &&
      window.screen.width === window.innerWidth && window.screen.height === window.innerHeight &&
      frameWidth >= 0 && frameWidth <= 32 && frameHeight >= 40 && frameHeight <= 200;
  }

  function behavior() {
    var now = performance.now();
    if (!startedAt) startedAt = now;
    if (visibleAt === 0 && (!document.visibilityState || document.visibilityState === "visible")) {
      visibleAt = now;
    }
    var curVisible = Math.max(250, getVisibleMs(now));
    var rawElapsed = Math.round(now - startedAt);
    var curElapsed = Math.max(rawElapsed, curVisible);
    if (curElapsed > curVisible * 2) {
      curElapsed = Math.round(curVisible * 2);
    }

    var mode = interactionMode;
    if (!mode) {
      if (touchEvents > 0) mode = "touch";
      else if (pointerEvents > 0) mode = "pointer";
      else mode = "keyboard";
    }

    return {
      elapsed_ms: Math.min(290000, Math.max(500, curElapsed)),
      visible_ms: Math.min(290000, curVisible),
      pointer_events: pointerEvents,
      pointer_travel: Math.min(5, Math.max(0, pointerTravel)),
      touch_events: touchEvents,
      target_hits: targetHits,
      focus_changes: Math.min(100, Math.max(0, focusChanges)),
      viewport: window.innerWidth < 700 ? "small" : "large",
      interaction_mode: mode,
      webdriver: automated(),
      screen_w: window.screen ? (window.screen.width || 0) : 0,
      screen_h: window.screen ? (window.screen.height || 0) : 0,
      plugins_len: navigator.plugins ? navigator.plugins.length : 0,
      languages: navigator.languages ? navigator.languages.length : (navigator.language ? 1 : 0),
      hardware_concurrency: navigator.hardwareConcurrency || 0
    };
  }

  async function run() {
    if (!PoW || typeof PoW.solve !== "function") {
      fail("Your browser does not support this verification.", 0);
      return;
    }
    try {
      var nonce = await PoW.solve(TOKEN, DIFFICULTY, function (pct) { store.set({ progress: pct }); });
      var elapsedSoFar = performance.now() - (startedAt || performance.now());
      if (elapsedSoFar < 550) {
        await new Promise(function (r) { setTimeout(r, Math.ceil(550 - elapsedSoFar)); });
      }
      var res = await fetch("/__waf/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: TOKEN, nonce: nonce, target_id: TARGET, behavior: behavior() })
      });
      if (res.ok) {
        succeed();
        await leave();
      } else {
        var errData = null;
        try { errData = await res.json(); } catch (_) {}
        var reason = (errData && errData.error) ? errData.error : ("HTTP " + res.status);
        var wait = res.status === 429 ? Math.min(300, Math.max(1, Number(res.headers.get("Retry-After")) || 5)) : 0;
        fail(reason === "interaction verification failed" ? "We could not verify your interaction. Try again." : "Verification could not be completed. Try again.", wait);
      }
    } catch (_) {
      fail("Verification could not be completed. Try again.", 0);
    }
  }

  function startInteractive(event) {
    if (!event || !event.isTrusted) return;
    if (hasFailed) {
      location.reload();
      return;
    }
    // Check pointer and touch activation against the button's current bounds.
    // Coordinates stay in the browser; only the aggregate target hit is sent.
    if (event.detail !== 0) {
      var rect = humanButton.getBoundingClientRect();
      if (!Number.isFinite(event.clientX) || !Number.isFinite(event.clientY) ||
          event.clientX < rect.left || event.clientX > rect.right ||
          event.clientY < rect.top || event.clientY > rect.bottom) return;
    }
    // Keyboard and assistive-technology activation generally produces a
    // click with detail zero, without a preceding pointer event.
    if (event.detail === 0) interactionMode = "keyboard";
    else if (!interactionMode) interactionMode = event.pointerType === "touch" ? "touch" : "pointer";
    targetHits = Math.min(2, targetHits + 1);
    if (humanButton) humanButton.disabled = true;
    var box = RT.el("human-check-box");
    if (box) box.className = "check-box loading";
    var label = RT.el("human-check-label");
    if (label) label.textContent = "Verifying…";
    store.set({ status: "solving", progress: 1, showSpinner: false, message: "Completing interaction verification…" });
    run();
  }

  if (MODE === "interactive") {
    if (humanButton) {
      humanButton.addEventListener("keydown", function (event) {
        if (event.isTrusted && (event.key === "Enter" || event.key === " ")) interactionMode = "keyboard";
      });
      humanButton.addEventListener("click", startInteractive);
    }
  } else {
    run();
  }
})(WafChallengeRuntime, WafPoWSolver);
