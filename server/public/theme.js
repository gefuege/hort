// Theme choice (system / light / dark) and responsive primary navbar for every page.
// Classic script in <head>, no defer: data-theme and <meta name="color-scheme"> are
// set before first paint so the wrong theme never flashes.
(function () {
  var KEY = "hort.theme";
  var root = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  var renderSwitch = null;

  function stored() {
    try {
      var v = localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "system";
    } catch (e) {
      return "system";
    }
  }

  function apply(choice) {
    if (choice === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", choice);
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", choice === "system" ? "light dark" : choice);
  }

  function save(choice) {
    try {
      if (choice === "system") localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, choice);
    } catch (e) {}
  }

  var current = stored();
  apply(current);

  // One small icon per choice: [element, attributes]; class "fill" is a filled shape.
  var ICONS = {
    system: [["circle", { cx: 8, cy: 8, r: 6 }], ["path", { d: "M8 2a6 6 0 0 0 0 12z", class: "fill" }]],
    light: [["circle", { cx: 8, cy: 8, r: 2.8 }], ["path", { d: "M8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6M3.2 3.2l1.1 1.1M11.7 11.7l1.1 1.1M3.2 12.8l1.1-1.1M11.7 4.3l1.1-1.1" }]],
    dark: [["path", { d: "M13.5 9.6A5.8 5.8 0 1 1 6.4 2.5a4.6 4.6 0 0 0 7.1 7.1z" }]],
  };

  function icon(choice) {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("aria-hidden", "true");
    ICONS[choice].forEach(function (part) {
      var el = document.createElementNS(ns, part[0]);
      Object.keys(part[1]).forEach(function (k) {
        el.setAttribute(k, String(part[1][k]));
      });
      svg.appendChild(el);
    });
    return svg;
  }

  function systemLabel() {
    if (!mq) return "System";
    return "System (currently " + (mq.matches ? "dark" : "light") + ")";
  }

  function setupNav(header) {
    var menu = header.querySelector(".site-menu");
    if (!menu) return;
    var lastCollapsedWidth = 0;

    function measure(force) {
      var isWide = header.classList.contains("is-wide");
      var w = header.clientWidth;
      if (!force && !isWide && w <= lastCollapsedWidth) return;

      var wasOpen = false;
      try {
        wasOpen = menu.hasAttribute("popover") && menu.matches(":popover-open");
      } catch (e) {}

      header.classList.add("is-measuring", "is-wide");
      menu.removeAttribute("popover");
      var fits = header.scrollWidth <= header.clientWidth + 1;
      if (fits) {
        header.classList.add("is-wide");
        lastCollapsedWidth = 0;
      } else {
        header.classList.remove("is-wide");
        menu.setAttribute("popover", "auto");
        lastCollapsedWidth = w;
        if (wasOpen && typeof menu.showPopover === "function") {
          try {
            menu.showPopover();
          } catch (e) {}
        }
      }
      requestAnimationFrame(function () {
        header.classList.remove("is-measuring");
      });
    }

    menu.addEventListener("click", function (e) {
      var link = e.target && e.target.closest ? e.target.closest("a") : null;
      if (link && menu.hasAttribute("popover") && typeof menu.hidePopover === "function") {
        try {
          menu.hidePopover();
        } catch (err) {}
      }
    });

    if (typeof ResizeObserver === "function") {
      var ro = new ResizeObserver(function () {
        measure(false);
      });
      ro.observe(header);
      ro.observe(menu);
    } else {
      window.addEventListener("resize", function () {
        measure(true);
      });
    }
    window.addEventListener("hort:nav", function () {
      measure(true);
    });
    measure(true);
  }

  function mount() {
    var nav = document.querySelector(".m-nav");
    if (!nav) return;
    var group = document.createElement("div");
    group.className = "theme-switch";
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", "Theme");
    var buttons = ["system", "light", "dark"].map(function (choice) {
      var b = document.createElement("button");
      b.type = "button";
      b.value = choice;
      b.appendChild(icon(choice));
      b.addEventListener("click", function () {
        current = choice;
        apply(choice);
        save(choice);
        render();
      });
      group.appendChild(b);
      return b;
    });
    function render() {
      buttons.forEach(function (b) {
        var label = b.value === "system" ? systemLabel() : b.value[0].toUpperCase() + b.value.slice(1) + " theme";
        b.title = label;
        b.setAttribute("aria-label", label);
        b.setAttribute("aria-pressed", String(b.value === current));
      });
    }
    renderSwitch = render;
    render();
    nav.appendChild(group);
    if (mq && typeof mq.addEventListener === "function") {
      mq.addEventListener("change", render);
    }
    setupNav(nav);
  }

  window.addEventListener("storage", function (e) {
    if (e.key === KEY || e.key === null) {
      current = stored();
      apply(current);
      if (renderSwitch) renderSwitch();
    }
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
  else mount();
})();
