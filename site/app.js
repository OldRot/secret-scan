// secret-scan marketing site interactions
(function () {
  "use strict";

  // Copy to clipboard
  function copyText(text, btn) {
    var ok = false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        markCopied(btn);
      }).catch(function () { fallbackCopy(text, btn); });
      return;
    }
    fallbackCopy(text, btn);
  }
  function fallbackCopy(text, btn) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); markCopied(btn); } catch (e) {}
    document.body.removeChild(ta);
  }
  function markCopied(btn) {
    if (!btn) return;
    var prev = btn.textContent;
    btn.textContent = "Copied";
    btn.classList.add("copied");
    setTimeout(function () { btn.textContent = prev; btn.classList.remove("copied"); }, 1600);
  }

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-copy]");
    if (btn) {
      e.preventDefault();
      copyText(btn.getAttribute("data-copy"), btn);
    }
    var tab = e.target.closest("[data-tab]");
    if (tab) {
      var group = tab.getAttribute("data-tab-group");
      var target = tab.getAttribute("data-tab");
      document.querySelectorAll('[data-tab-group="' + group + '"] .tab').forEach(function (t) { t.classList.remove("active"); });
      tab.classList.add("active");
      document.querySelectorAll('[data-panel-group="' + group + '"] .tabpanel').forEach(function (p) { p.classList.remove("active"); });
      var panel = document.querySelector('[data-panel-group="' + group + '"] [data-panel="' + target + '"]');
      if (panel) panel.classList.add("active");
    }
    var q = e.target.closest(".faq-q");
    if (q) {
      q.parentElement.classList.toggle("open");
    }
    var toggle = e.target.closest(".nav-toggle");
    if (toggle) {
      document.querySelector(".nav-links").classList.toggle("open");
    }
  });

  // Scroll reveal
  var revealEls = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
      });
    }, { threshold: 0.12 });
    revealEls.forEach(function (el) { io.observe(el); });
  } else {
    revealEls.forEach(function (el) { el.classList.add("in"); });
  }

  // Terminal typing demo
  var term = document.getElementById("terminal-body");
  if (term) {
    var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var sequences = [
      { lines: [
        { t: "$ secret-scan . --git-history", c: "prompt", d: 40 },
        { t: "Scanning 1,247 files...", c: "out", d: 600 },
        { t: "Found 2 secrets:", c: "out", d: 400 },
        { t: "  src/config.rs:12  aws-access-key   AKIA...EXAMPLE", c: "hit", d: 300 },
        { t: "  .env.example:3    github-pat       ghp_...xyz", c: "hit", d: 300 },
        { t: "Scanning git history (142 commits)...", c: "out", d: 700 },
        { t: "  commit a1b2c3d  github-pat in .env (removed in later commit)", c: "hit", d: 400 },
        { t: "Done. 2 findings. Exit code 1", c: "danger", d: 600 },
      ]},
      { lines: [
        { t: "", c: "out", d: 900 },
        { t: "$ secret-scan . --git-history", c: "prompt", d: 40 },
        { t: "Scanning 1,247 files...", c: "out", d: 500 },
        { t: "No secrets found. Exit code 0", c: "ok", d: 600 },
      ]}
    ];

    function typeLine(text, cls, cb) {
      var el = document.createElement("div");
      el.className = "t-line " + cls;
      term.appendChild(el);
      if (reduced) { el.textContent = text; cb(); return; }
      var i = 0;
      function step() {
        if (i <= text.length) {
          el.textContent = text.slice(0, i);
          i++;
          setTimeout(step, 12);
        } else { cb(); }
      }
      step();
    }

    function runSeq(seq, cb) {
      var idx = 0;
      function next() {
        if (idx >= seq.lines.length) { cb(); return; }
        var l = seq.lines[idx++];
        setTimeout(function () {
          typeLine(l.t, l.c, next);
        }, l.d);
      }
      next();
    }

    function loop() {
      term.innerHTML = "";
      runSeq(sequences[0], function () {
        runSeq(sequences[1], function () {
          setTimeout(loop, 4000);
        });
      });
    }
    setTimeout(loop, 600);
  }
})();