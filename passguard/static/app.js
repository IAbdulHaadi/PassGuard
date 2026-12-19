"use strict";

// PassGuard front end. All results are inserted with textContent (never innerHTML),
// so nothing a user types can be executed as HTML or JavaScript.
(() => {
  const $ = (id) => document.getElementById(id);

  function setActiveNav(name) {
    document.querySelectorAll("[data-nav]").forEach((link) => {
      link.classList.toggle("active", link.dataset.nav === name);
    });
  }

  async function postJSON(url, body) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => ({ error: "Unexpected response from the server." }));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
    return data;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  if (!$("panel-check")) {
    setActiveNav("learn");
    return;
  }

  /* ------------------------------ Tabs ------------------------------ */
  function showTab(name) {
    ["check", "generate"].forEach((tab) => {
      $(`panel-${tab}`).hidden = tab !== name;
      const button = $(`tab-${tab}`);
      button.setAttribute("aria-selected", String(tab === name));
      button.classList.toggle("active", tab === name);
    });
    setActiveNav(name);
    if (name === "generate" && !$("generated").textContent) generate();
  }

  document.querySelectorAll("[data-tab]").forEach((button) => {
    button.addEventListener("click", () => {
      history.replaceState(null, "", `#${button.dataset.tab}`);
      showTab(button.dataset.tab);
    });
  });
  window.addEventListener("hashchange", () => showTab(location.hash === "#generate" ? "generate" : "check"));

  /* ------------------------- Strength checker ------------------------ */
  const input = $("password");
  const segments = document.querySelectorAll(".meter .seg");
  let debounce = null;
  let latestRequest = 0;

  input.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(runAnalysis, 120);
    $("breach-result").textContent = "";
    $("breach-result").className = "breach-result";
  });

  $("toggle-visibility").addEventListener("click", (event) => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    event.currentTarget.textContent = show ? "Hide" : "Show";
    event.currentTarget.setAttribute("aria-pressed", String(show));
  });

  async function runAnalysis() {
    const password = input.value;
    const requestId = ++latestRequest;
    if (!password) {
      renderEmpty();
      return;
    }
    try {
      const report = await postJSON("/api/analyze", { password });
      if (requestId === latestRequest) renderReport(report);
    } catch (error) {
      $("strength-label").textContent = error.message;
    }
  }

  function setMeter(score) {
    segments.forEach((segment, index) => {
      segment.className = index <= score ? `seg on s${score}` : "seg";
    });
  }

  function renderEmpty() {
    segments.forEach((segment) => (segment.className = "seg"));
    $("strength-label").textContent = "Waiting for a password";
    $("strength-label").className = "strength-label";
    $("strength-bits").textContent = "";
    $("results").hidden = true;
  }

  function renderReport(report) {
    setMeter(report.score);
    const label = $("strength-label");
    label.textContent = report.label;
    label.className = `strength-label s${report.score}`;
    $("strength-bits").textContent =
      `≈ ${report.entropy_bits} bits of strength · ${report.length} characters`;

    document.querySelectorAll("#checklist li").forEach((item) => {
      item.classList.toggle("ok", Boolean(report.checks[item.dataset.check]));
    });

    const body = $("crack-times");
    body.replaceChildren();
    report.crack_times.forEach((row) => {
      const tr = document.createElement("tr");
      tr.append(el("td", "", row.scenario), el("td", "muted", row.rate), el("td", "time", row.time));
      body.append(tr);
    });

    const patterns = $("patterns");
    patterns.replaceChildren();
    if (report.patterns.length === 0) {
      patterns.append(el("p", "muted", "No guessable patterns found: an attacker would have to brute-force it."));
    } else {
      report.patterns.forEach((pattern) => {
        const chip = el("span", `chip type-${pattern.type}`);
        chip.append(el("code", "", pattern.token), el("small", "", pattern.description));
        patterns.append(chip);
      });
    }

    const warnings = $("warnings");
    warnings.replaceChildren(...report.warnings.map((text) => el("li", "", text)));
    const suggestions = $("suggestions");
    suggestions.replaceChildren(...report.suggestions.map((text) => el("li", "", text)));

    $("results").hidden = false;
  }

  $("breach-button").addEventListener("click", async () => {
    const result = $("breach-result");
    const password = input.value;
    if (!password) {
      result.textContent = "Type a password first.";
      return;
    }
    result.className = "breach-result";
    result.textContent = "Checking…";
    try {
      const data = await postJSON("/api/breach", { password });
      if (!data.checked) {
        result.className = "breach-result warn";
        result.textContent = data.error;
      } else if (data.found) {
        result.className = "breach-result bad";
        result.textContent = `Found in ${data.count.toLocaleString()} leaked passwords. Do not use this password anywhere.`;
      } else {
        result.className = "breach-result good";
        result.textContent = "Not found in known data breaches. (A weak password is still weak, so check the score too.)";
      }
    } catch (error) {
      result.className = "breach-result warn";
      result.textContent = error.message;
    }
  });

  /* ---------------------------- Generator ---------------------------- */
  let mode = "password";

  document.querySelectorAll(".seg-option").forEach((option) => {
    option.addEventListener("click", () => {
      mode = option.dataset.mode;
      document.querySelectorAll(".seg-option").forEach((other) => {
        other.setAttribute("aria-checked", String(other === option));
      });
      $("options-password").hidden = mode !== "password";
      $("options-passphrase").hidden = mode !== "passphrase";
      generate();
    });
  });

  [["length", "length-value"], ["words", "words-value"]].forEach(([sliderId, valueId]) => {
    $(sliderId).addEventListener("input", () => {
      $(valueId).textContent = $(sliderId).value;
      generate();
    });
  });
  document.querySelectorAll(".options input[type=checkbox], .options select").forEach((control) => {
    control.addEventListener("change", generate);
  });
  $("generate-button").addEventListener("click", generate);

  async function generate() {
    const output = $("generated");
    try {
      const data = mode === "password"
        ? await postJSON("/api/generate", {
            length: Number($("length").value),
            lowercase: $("opt-lowercase").checked,
            uppercase: $("opt-uppercase").checked,
            digits: $("opt-digits").checked,
            symbols: $("opt-symbols").checked,
            exclude_ambiguous: $("opt-ambiguous").checked,
          })
        : await postJSON("/api/passphrase", {
            words: Number($("words").value),
            separator: $("separator").value,
            capitalize: $("opt-capitalize").checked,
            add_number: $("opt-number").checked,
          });
      output.classList.remove("error");
      output.textContent = data.password;
      const label = $("gen-label");
      label.textContent = data.label;
      label.className = `strength-label s${data.score}`;
      const fastest = data.crack_times[data.crack_times.length - 1];
      $("gen-detail").textContent =
        `${data.entropy_bits} bits of randomness · ${fastest.time} to crack even at ${fastest.rate}`;
    } catch (error) {
      output.classList.add("error");
      output.textContent = error.message;
      $("gen-label").textContent = "";
      $("gen-detail").textContent = "";
    }
  }

  $("copy-button").addEventListener("click", async (event) => {
    const text = $("generated").textContent;
    if (!text || $("generated").classList.contains("error")) return;
    const button = event.currentTarget;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied!";
    } catch {
      button.textContent = "Copy failed";
    }
    setTimeout(() => (button.textContent = "Copy"), 1500);
  });

  $("check-generated").addEventListener("click", () => {
    const text = $("generated").textContent;
    if (!text || $("generated").classList.contains("error")) return;
    input.value = text;
    history.replaceState(null, "", "#check");
    showTab("check");
    runAnalysis();
  });

  showTab(location.hash === "#generate" ? "generate" : "check");
})();
