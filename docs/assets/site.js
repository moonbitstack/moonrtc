/* moonrtc site chrome: theme, language, floating controls, overlay scrollbar,
   reading guard, code copy, header search, sidebar spy and API filter. */
(function () {
  "use strict";

  var root = document.documentElement;
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  var THEME_KEY = "moonrtc.theme";
  var TZ_KEY = "moonrtc.tz";
  var LANG_KEY = "moonrtc.lang";
  var MODES = ["system", "light", "dark", "scheduled"];
  var DICT = (window.MOONRTC_I18N && window.MOONRTC_I18N["zh"]) || {};
  var media = window.matchMedia("(prefers-color-scheme: dark)");

  function store(key, value) {
    try {
      if (value === null) {
        window.sessionStorage.removeItem(key);
      } else {
        window.sessionStorage.setItem(key, value);
      }
    } catch (error) {
      /* Storage may be blocked in private windows; the page still works. */
    }
  }

  function read(key) {
    try {
      return window.sessionStorage.getItem(key);
    } catch (error) {
      return null;
    }
  }

  /* ---------------------------------------------------------------- */
  /* Theme: system / light / dark / scheduled (07:00–19:00 in a zone)  */
  /* ---------------------------------------------------------------- */

  function validZone(zone) {
    try {
      new Intl.DateTimeFormat("en-GB", { timeZone: zone }).format(new Date());
      return true;
    } catch (error) {
      return false;
    }
  }

  var mode = read(THEME_KEY);
  if (MODES.indexOf(mode) === -1) mode = "system";
  var zone = read(TZ_KEY);
  if (!zone || !validZone(zone)) {
    try {
      zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    } catch (error) {
      zone = "UTC";
    }
  }

  function hourInZone(now) {
    try {
      var parts = new Intl.DateTimeFormat("en-GB", {
        timeZone: zone,
        hour: "2-digit",
        hourCycle: "h23"
      }).formatToParts(now);
      for (var i = 0; i < parts.length; i += 1) {
        if (parts[i].type === "hour") return parseInt(parts[i].value, 10);
      }
    } catch (error) {
      /* Fall through to the local clock. */
    }
    return now.getHours();
  }

  function resolveTheme() {
    if (mode === "light" || mode === "dark") return mode;
    if (mode === "scheduled") {
      var hour = hourInZone(new Date());
      return hour >= 7 && hour < 19 ? "light" : "dark";
    }
    return media.matches ? "dark" : "light";
  }

  function tr(key, fallback) {
    var lang = currentLanguage || detectLanguage();
    return lang === "zh" ? (DICT[key] || fallback) : fallback;
  }

  var optionButtons = Array.prototype.slice.call(document.querySelectorAll("[data-theme-option]"));
  var tzForm = document.querySelector("[data-tz-form]");
  var tzInput = document.querySelector("[data-tz-input]");
  var tzStatus = document.querySelector("[data-tz-status]");
  var clockNote = document.querySelector("[data-theme-clock]");
  var modeLabel = document.querySelector("[data-theme-label]");

  function paintThemeControls() {
    optionButtons.forEach(function (button) {
      var active = button.getAttribute("data-theme-option") === mode;
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
    if (modeLabel) modeLabel.textContent = tr("theme." + mode, mode.charAt(0).toUpperCase() + mode.slice(1));
    if (tzInput && document.activeElement !== tzInput) tzInput.value = zone;
    Array.prototype.forEach.call(document.querySelectorAll("[data-tz-preset]"), function (button) {
      button.classList.toggle("is-active", button.getAttribute("data-tz-preset") === zone);
    });
    if (clockNote) {
      var now = new Date();
      var hour = hourInZone(now);
      var clock = now.toLocaleTimeString("en-GB", {
        timeZone: zone,
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23"
      });
      clockNote.textContent = clock + " " + tr("theme.in", "in") + " " + zone + " · " +
        (hour >= 7 && hour < 19 ? tr("theme.day", "daylight hours") : tr("theme.night", "night hours"));
    }
  }

  function applyTheme() {
    var resolved = resolveTheme();
    root.setAttribute("data-theme", resolved);
    root.setAttribute("data-mode", mode);
    root.style.colorScheme = resolved;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", resolved === "dark" ? "#0a2438" : "#11476b");
    paintThemeControls();
  }

  optionButtons.forEach(function (button) {
    button.addEventListener("click", function () {
      var next = button.getAttribute("data-theme-option");
      if (MODES.indexOf(next) === -1) return;
      mode = next;
      store(THEME_KEY, mode);
      applyTheme();
    });
  });

  function setZone(next) {
    var clean = String(next || "").trim();
    if (!clean) {
      if (tzStatus) tzStatus.textContent = tr("theme.zoneEmpty", "Enter an IANA name such as Europe/Berlin.");
      return false;
    }
    if (!validZone(clean)) {
      if (tzStatus) tzStatus.textContent = tr("theme.zoneUnknown", "Unknown IANA timezone: ") + clean;
      return false;
    }
    zone = clean;
    store(TZ_KEY, zone);
    if (tzStatus) tzStatus.textContent = tr("theme.zoneSet", "Timezone set to ") + zone + ".";
    applyTheme();
    return true;
  }

  if (tzForm) {
    tzForm.addEventListener("submit", function (event) {
      event.preventDefault();
      setZone(tzInput ? tzInput.value : zone);
    });
  }
  Array.prototype.forEach.call(document.querySelectorAll("[data-tz-preset]"), function (button) {
    button.addEventListener("click", function () {
      setZone(button.getAttribute("data-tz-preset"));
    });
  });

  var appearanceButton = document.querySelector("[data-appearance-toggle]");
  var appearancePanel = document.querySelector("[data-appearance-panel]");
  function closeAppearance() {
    if (!appearanceButton || !appearancePanel) return;
    appearanceButton.setAttribute("aria-expanded", "false");
    appearancePanel.hidden = true;
  }
  if (appearanceButton && appearancePanel) {
    appearanceButton.addEventListener("click", function (event) {
      event.stopPropagation();
      var open = appearancePanel.hidden;
      appearancePanel.hidden = !open;
      appearanceButton.setAttribute("aria-expanded", open ? "true" : "false");
      if (open) {
        var first = appearancePanel.querySelector("[data-theme-option][aria-pressed='true']") || appearancePanel.querySelector("button");
        if (first) first.focus();
      }
    });
    document.addEventListener("click", function (event) {
      if (appearancePanel.hidden) return;
      if (event.target.closest("[data-appearance-panel]") || event.target.closest("[data-appearance-toggle]")) return;
      closeAppearance();
    });
  }

  applyTheme();
  window.setInterval(applyTheme, 30000);
  if (media.addEventListener) media.addEventListener("change", applyTheme);

  /* ---------------------------------------------------------------- */
  /* Language: English default, Chinese when the browser prefers it    */
  /* ---------------------------------------------------------------- */

  function detectLanguage() {
    var saved = read(LANG_KEY);
    if (saved === "en" || saved === "zh") return saved;
    var languages = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || "en"];
    var first = String(languages[0] || "en").toLowerCase();
    return first.indexOf("zh") === 0 ? "zh" : "en";
  }

  var currentLanguage = null;

  function applyLanguage(language) {
    currentLanguage = language;
    root.setAttribute("data-lang", language);
    root.lang = language === "zh" ? "zh" : "en";
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n]"), function (node) {
      if (!node.hasAttribute("data-en-html")) node.setAttribute("data-en-html", node.innerHTML);
      var key = node.getAttribute("data-i18n");
      node.innerHTML = language === "zh" ? (DICT[key] || node.getAttribute("data-en-html")) : node.getAttribute("data-en-html");
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n-ph]"), function (node) {
      if (!node.hasAttribute("data-en-ph")) node.setAttribute("data-en-ph", node.getAttribute("placeholder") || "");
      var key = node.getAttribute("data-i18n-ph");
      node.setAttribute("placeholder", language === "zh" ? (DICT[key] || node.getAttribute("data-en-ph")) : node.getAttribute("data-en-ph"));
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n-aria]"), function (node) {
      if (!node.hasAttribute("data-en-aria")) node.setAttribute("data-en-aria", node.getAttribute("aria-label") || "");
      var key = node.getAttribute("data-i18n-aria");
      node.setAttribute("aria-label", language === "zh" ? (DICT[key] || node.getAttribute("data-en-aria")) : node.getAttribute("data-en-aria"));
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-lang-chip]"), function (chip) {
      chip.setAttribute("aria-pressed", chip.getAttribute("data-lang-chip") === language ? "true" : "false");
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-lang-label]"), function (label) {
      label.textContent = language;
    });
    paintThemeControls();
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-lang-chip]"), function (chip) {
    chip.addEventListener("click", function () {
      var next = chip.getAttribute("data-lang-chip");
      if (next !== "en" && next !== "zh") return;
      store(LANG_KEY, next);
      applyLanguage(next);
    });
  });

  /* ---------------------------------------------------------------- */
  /* Floating controls (Getting Help / Language / Version / Top)       */
  /* Hover previews a popover; a click pins it open until an entry is   */
  /* chosen, the trigger is clicked again or a click lands outside.     */
  /* ---------------------------------------------------------------- */

  var fabPops = Array.prototype.slice.call(document.querySelectorAll("[data-fab-pop], [data-lang-tray]"));
  var fabStacks = Array.prototype.slice.call(document.querySelectorAll(".doc-fabs .fab-stack"));
  var scrollTopButton = document.querySelector("[data-scroll-top]");
  var openPop = null;
  var openMode = null;
  var closeTimer = null;

  function triggerForStack(stack) {
    return stack ? stack.querySelector("[data-fab-toggle], [data-lang-toggle]") : null;
  }

  function popForStack(stack) {
    return stack ? stack.querySelector("[data-fab-pop], [data-lang-tray]") : null;
  }

  function clearCloseTimer() {
    if (closeTimer) {
      window.clearTimeout(closeTimer);
      closeTimer = null;
    }
  }

  function closePop(pop) {
    if (!pop) return;
    pop.hidden = true;
    var owner = triggerForStack(pop.parentElement);
    if (owner) owner.setAttribute("aria-expanded", "false");
    clearCloseTimer();
    if (openPop === pop) {
      openPop = null;
      openMode = null;
    }
  }

  function closeAllPops(except) {
    clearCloseTimer();
    Array.prototype.forEach.call(fabPops, function (pop) {
      if (pop !== except) closePop(pop);
    });
    if (!except) {
      openPop = null;
      openMode = null;
    }
  }

  function showPop(stack, pop, button, mode) {
    clearCloseTimer();
    if (openPop && openPop !== pop) closeAllPops(pop);
    pop.hidden = false;
    button.setAttribute("aria-expanded", "true");
    openPop = pop;
    openMode = mode;
  }

  function scheduleHoverClose(pop) {
    clearCloseTimer();
    closeTimer = window.setTimeout(function () {
      closeTimer = null;
      if (openPop === pop && openMode === "hover") closePop(pop);
    }, 220);
  }

  Array.prototype.forEach.call(fabStacks, function (stack) {
    var pop = popForStack(stack);
    var button = triggerForStack(stack);
    if (!pop || !button) return;

    button.addEventListener("click", function (event) {
      event.stopPropagation();
      clearCloseTimer();
      if (openPop === pop && openMode === "pinned") {
        closePop(pop);
      } else if (openPop === pop && openMode === "hover") {
        openMode = "pinned";
        button.setAttribute("aria-expanded", "true");
      } else {
        showPop(stack, pop, button, "pinned");
      }
    });

    stack.addEventListener("pointerenter", function (event) {
      if (event.pointerType === "touch") return;
      clearCloseTimer();
      if (openPop === pop) return;
      if (openMode === "pinned") return;
      showPop(stack, pop, button, "hover");
    });

    stack.addEventListener("pointerleave", function (event) {
      if (event.pointerType === "touch") return;
      if (openPop === pop && openMode === "hover") scheduleHoverClose(pop);
    });

    pop.addEventListener("pointerenter", function (event) {
      if (event.pointerType === "touch") return;
      clearCloseTimer();
    });

    pop.addEventListener("pointerleave", function (event) {
      if (event.pointerType === "touch") return;
      if (openPop === pop && openMode === "hover") scheduleHoverClose(pop);
    });

    pop.addEventListener("click", function (event) {
      if (event.target.closest && event.target.closest("a, [data-lang-chip]")) closePop(pop);
    });
  });

  document.addEventListener("click", function (event) {
    if (event.target.closest("[data-fab-pop], [data-lang-tray], [data-fab-toggle], [data-lang-toggle]")) return;
    closeAllPops(null);
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      var wasOpen = openPop;
      closeAllPops(null);
      closeAppearance();
      if (wasOpen) {
        var owner = triggerForStack(wasOpen.parentElement);
        if (owner) owner.focus();
      }
    }
  });

  Array.prototype.forEach.call(document.querySelectorAll("[data-scroll-top]"), function (button) {
    button.addEventListener("click", function () {
      window.scrollTo({ top: 0, behavior: reduceMotion.matches ? "auto" : "smooth" });
    });
  });

  applyLanguage(detectLanguage());

  /* ---------------------------------------------------------------- */
  /* Overlay page scrollbar (native page scrollbar stays hidden)       */
  /* ---------------------------------------------------------------- */

  var thumb = document.querySelector("[data-scroll-thumb]");
  var dragState = null;
  var scrollTicking = false;

  function layoutScrollbar() {
    scrollTicking = false;
    var doc = root;
    var viewport = window.innerHeight;
    var total = doc.scrollHeight;
    var max = Math.max(0, total - viewport);
    var y = window.scrollY || doc.scrollTop || 0;
    var atTop = y <= 4;
    root.classList.toggle("has-scrolled", !atTop);
    if (scrollTopButton) {
      if (atTop) {
        if (!scrollTopButton.classList.contains("is-hidden-top")) {
          scrollTopButton.classList.add("is-hidden-top");
          scrollTopButton.setAttribute("aria-hidden", "true");
          scrollTopButton.tabIndex = -1;
        }
      } else if (scrollTopButton.classList.contains("is-hidden-top")) {
        scrollTopButton.classList.remove("is-hidden-top");
        scrollTopButton.removeAttribute("aria-hidden");
        scrollTopButton.tabIndex = 0;
      }
    }
    if (!thumb) return;
    var track = Math.max(40, viewport - 16);
    var height = Math.max(36, Math.min(track, Math.round((viewport / total) * track)));
    var top = 8 + (max > 0 ? (y / max) * (track - height) : 0);
    thumb.style.height = height + "px";
    thumb.style.top = Math.round(top) + "px";
  }

  function requestScrollLayout() {
    if (scrollTicking) return;
    scrollTicking = true;
    window.requestAnimationFrame(layoutScrollbar);
  }

  if (thumb) {
    thumb.addEventListener("pointerdown", function (event) {
      var total = root.scrollHeight;
      var max = Math.max(0, total - window.innerHeight);
      if (max <= 0) return;
      event.preventDefault();
      thumb.setPointerCapture(event.pointerId);
      root.classList.add("is-dragging");
      dragState = {
        pointerId: event.pointerId,
        startY: event.clientY,
        startScroll: window.scrollY || 0,
        thumbHeight: thumb.getBoundingClientRect().height
      };
    });
    thumb.addEventListener("pointermove", function (event) {
      if (!dragState || event.pointerId !== dragState.pointerId) return;
      var max = Math.max(0, root.scrollHeight - window.innerHeight);
      var track = Math.max(40, window.innerHeight - 16);
      var span = Math.max(1, track - dragState.thumbHeight);
      var delta = (event.clientY - dragState.startY) / span;
      window.scrollTo(0, dragState.startScroll + delta * max);
    });
    function releaseDrag(event) {
      if (!dragState || event.pointerId !== dragState.pointerId) return;
      dragState = null;
      root.classList.remove("is-dragging");
    }
    thumb.addEventListener("pointerup", releaseDrag);
    thumb.addEventListener("pointercancel", releaseDrag);
  }

  window.addEventListener("scroll", requestScrollLayout, { passive: true });
  window.addEventListener("resize", requestScrollLayout);
  layoutScrollbar();

  /* ---------------------------------------------------------------- */
  /* Selection and drag guards                                         */
  /* ---------------------------------------------------------------- */

  document.addEventListener("dragstart", function (event) {
    event.preventDefault();
  }, true);

  document.addEventListener("keydown", function (event) {
    var key = (event.key || "").toLowerCase();
    if (!(event.ctrlKey || event.metaKey) || event.altKey || key !== "a") return;
    var active = document.activeElement;
    var tag = active ? active.tagName : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || (active && active.isContentEditable)) return;
    event.preventDefault();
    var selection = window.getSelection();
    var anchor = selection && selection.anchorNode ? selection.anchorNode : active;
    var element = anchor && anchor.nodeType === 1 ? anchor : anchor && anchor.parentElement;
    var pre = element && element.closest ? element.closest("pre") : null;
    if (pre && selection) {
      var range = document.createRange();
      range.selectNodeContents(pre);
      selection.removeAllRanges();
      selection.addRange(range);
    }
  });

  /* ---------------------------------------------------------------- */
  /* Copy buttons on code blocks                                       */
  /* ---------------------------------------------------------------- */

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        return fallbackCopy(text);
      });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } catch (error) {
      /* Nothing else to try. */
    }
    document.body.removeChild(area);
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-copy]"), function (button) {
    button.addEventListener("click", function () {
      var scope = button.closest("figure.code") || button.closest(".plate") || button.closest(".sdp-panel");
      var pre = button.getAttribute("data-copy-target")
        ? document.querySelector(button.getAttribute("data-copy-target"))
        : scope && scope.querySelector("pre");
      if (!pre) return;
      var original = button.getAttribute("data-label") || button.textContent;
      copyText(pre.textContent || "").then(function () {
        button.textContent = currentLanguage === "zh" ? "已复制" : "Copied";
        button.classList.add("is-done");
        window.setTimeout(function () {
          button.textContent = original;
          button.classList.remove("is-done");
        }, 1400);
      });
    });
  });

  /* ---------------------------------------------------------------- */
  /* Header search: filters the sidebar contents of the current page   */
  /* ---------------------------------------------------------------- */

  var searchInput = document.querySelector("[data-site-search]");
  if (searchInput) {
    var sideLinks = Array.prototype.slice.call(document.querySelectorAll(".doc-side .side-nav li, .doc-side .api-nav li"));
    function runSearch() {
      var query = searchInput.value.trim().toLowerCase();
      var firstVisible = null;
      sideLinks.forEach(function (item) {
        var link = item.querySelector("a");
        if (!link) return;
        var hit = !query || (item.textContent + " " + link.getAttribute("href")).toLowerCase().indexOf(query) !== -1;
        item.hidden = !hit;
        if (hit && !firstVisible && item.parentElement && item.parentElement.classList.contains("side-nav")) {
          firstVisible = link;
        }
      });
      searchInput.setAttribute("data-first-href", firstVisible ? firstVisible.getAttribute("href") : "");
    }
    searchInput.addEventListener("input", runSearch);
    searchInput.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        searchInput.value = "";
        runSearch();
        searchInput.blur();
      } else if (event.key === "Enter") {
        event.preventDefault();
        var href = searchInput.getAttribute("data-first-href");
        if (href && href.charAt(0) === "#") {
          var target = document.getElementById(href.slice(1));
          if (target) target.scrollIntoView({ behavior: reduceMotion.matches ? "auto" : "smooth", block: "start" });
        }
      }
    });
  }

  /* ---------------------------------------------------------------- */
  /* Sidebar scroll spy                                                */
  /* ---------------------------------------------------------------- */

  var spySide = document.querySelector("[data-spy]");
  if (spySide) {
    var spyLinks = Array.prototype.slice.call(spySide.querySelectorAll("a[href^='#']"))
      .map(function (link) {
        return { link: link, section: document.getElementById(link.getAttribute("href").slice(1)) };
      })
      .filter(function (item) {
        return item.section;
      });
    var spyTicking = false;
    function runSpy() {
      spyTicking = false;
      if (!spyLinks.length) return;
      var line = root.clientHeight * 0.24;
      var current = spyLinks[0];
      spyLinks.forEach(function (item) {
        if (item.section.getBoundingClientRect().top <= line) current = item;
      });
      spyLinks.forEach(function (item) {
        var active = item === current;
        item.link.classList.toggle("is-active", active);
      });
    }
    window.addEventListener("scroll", function () {
      if (spyTicking) return;
      spyTicking = true;
      window.requestAnimationFrame(runSpy);
    }, { passive: true });
    runSpy();
  }

  /* ---------------------------------------------------------------- */
  /* API reference filter                                              */
  /* ---------------------------------------------------------------- */

  var apiFilter = document.querySelector("[data-api-filter]");
  if (apiFilter) {
    var packages = Array.prototype.slice.call(document.querySelectorAll(".api-package"));
    var entries = Array.prototype.slice.call(document.querySelectorAll(".api-entry"));
    var status = document.querySelector("[data-filter-status]");
    var empty = document.querySelector(".api-empty");
    var navItems = Array.prototype.slice.call(document.querySelectorAll(".api-nav ol.sub li"));
    var navPackages = Array.prototype.slice.call(document.querySelectorAll(".api-nav .nav-pkg-item"));

    function ownText(entry) {
      var clone = entry.cloneNode(true);
      Array.prototype.forEach.call(clone.querySelectorAll(".method-entry"), function (method) {
        method.remove();
      });
      return ((entry.getAttribute("data-search") || "") + " " + clone.textContent).toLowerCase();
    }

    function applyFilter(raw) {
      var query = String(raw || "").trim().toLowerCase();
      var shown = 0;
      entries.forEach(function (entry) {
        var methods = Array.prototype.slice.call(entry.querySelectorAll(".method-entry"));
        if (!query) {
          entry.hidden = false;
          methods.forEach(function (method) { method.hidden = false; });
          shown += 1;
          return;
        }
        var ownHit = ownText(entry).indexOf(query) !== -1;
        var anyMethod = false;
        methods.forEach(function (method) {
          var hit = ownHit || ((method.getAttribute("data-search") || "") + " " + method.textContent).toLowerCase().indexOf(query) !== -1;
          method.hidden = !hit;
          if (hit) anyMethod = true;
        });
        var visible = ownHit || anyMethod;
        entry.hidden = !visible;
        if (visible) shown += 1;
      });
      packages.forEach(function (section) {
        var any = Array.prototype.some.call(section.querySelectorAll(".api-entry"), function (entry) {
          return !entry.hidden;
        });
        section.hidden = !any;
        var title = section.querySelector(".group-title");
        if (title) title.hidden = !any;
      });
      if (status) {
        status.textContent = query
          ? shown + " / " + entries.length + (currentLanguage === "zh" ? " 条匹配" : " entries match")
          : "";
      }
      if (empty) empty.classList.toggle("is-visible", query && shown === 0);
      navPackages.forEach(function (item) {
        var subs = Array.prototype.slice.call(item.querySelectorAll("ol.sub li"));
        var any = false;
        subs.forEach(function (sub) {
          var link = sub.querySelector("a");
          var label = (sub.textContent + " " + (link ? link.getAttribute("href") : "")).toLowerCase();
          var hit = !query || label.indexOf(query) !== -1;
          sub.hidden = !hit;
          if (hit) any = true;
        });
        var pkgLink = item.querySelector(":scope > a");
        var pkgHit = !query || (pkgLink && pkgLink.textContent.toLowerCase().indexOf(query) !== -1);
        item.hidden = !(pkgHit || any) && !!query;
      });
    }

    apiFilter.addEventListener("input", function () {
      applyFilter(apiFilter.value);
    });
    var params = new URLSearchParams(window.location.search);
    if (params.get("q")) {
      apiFilter.value = params.get("q");
      applyFilter(apiFilter.value);
    }
  }
})();
