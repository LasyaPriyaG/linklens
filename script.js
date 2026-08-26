/* =====================================================
   LinkLens — "Pause Before You Click"
   An educational, defensive link & message analyzer.

   • Runs 100% in the browser — no backend, no network calls
   • Never opens links, downloads anything, or stores data
   • Results are simple heuristics for learning, NOT verdicts

   Structure of this file:
     1. Helpers & navigation
     2. Shared result rendering (score meter, advice, disclaimer)
     3. LINK analyzer (URL rules + scoring)
     4. MESSAGE analyzer (scam-pattern rules + scoring)
     5. Demo examples ("Try LinkLens")
     6. Wiring everything to the page
   ===================================================== */

"use strict";

/* -----------------------------------------------------
   1. HELPERS & NAVIGATION
----------------------------------------------------- */

// Tiny shorthand so the code below stays readable.
const $ = (selector) => document.querySelector(selector);

/**
 * Escape user-derived text before placing it inside HTML,
 * so special characters can never break or inject markup.
 */
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
}

/**
 * switchView(name)
 * Shows one of the three pages (home / check / learn) and
 * highlights the matching button in the top navigation.
 */
function switchView(viewName) {
  document.querySelectorAll(".view").forEach((view) => view.classList.add("hidden"));
  const target = $("#view-" + viewName);
  if (target) target.classList.remove("hidden");

  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.nav === viewName);
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
}

/**
 * getRiskLevel(score)
 * Converts a 0–100 score into a friendly risk level used for
 * colors, emoji and wording. Kept deliberately calm — the goal
 * is to inform, not to frighten.
 */
function getRiskLevel(score) {
  if (score >= 55) {
    return { key: "high", label: "High Risk", emoji: "🔴", cls: "risk-high",
             verdict: "🚨 Potentially suspicious. Several strong warning signs were found. Do not click, reply, or share any private information." };
  }
  if (score >= 30) {
    return { key: "medium", label: "Medium Risk", emoji: "🟡", cls: "risk-medium",
             verdict: "🤔 Potentially suspicious. Some common warning signs were found — take a closer look before trusting it." };
  }
  return { key: "low", label: "Low Risk", emoji: "🟢", cls: "risk-low",
           verdict: "✅ No obvious warning signs detected. That does <strong>not</strong> mean it is safe — always stay alert." };
}

/** countHyphens(text) — counts "-" characters (used for look-alike domain detection). */
function countHyphens(text) {
  return (text.match(/-/g) || []).length;
}

/** looksLikeIpAddress(host) — true when the host is four number groups, e.g. 192.168.0.1 */
function looksLikeIpAddress(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

/* -----------------------------------------------------
   2. SHARED RESULT RENDERING
----------------------------------------------------- */

// Safety tips shown after every analysis ("What should I do?").
const SAFETY_TIPS = [
  "Don’t click the suspicious link, and don’t download anything from it.",
  "Don’t share your OTP, password, PIN, or bank/card details — no real bank or company asks for them.",
  "Don’t send money or buy gift cards for anyone you haven’t verified.",
  "Verify independently: open the official app yourself, or type the organisation’s web address manually.",
  "Ask a trusted family member or friend if you are unsure.",
  "Report it — most countries have an official cybercrime portal (for example cybercrime.gov.in in India).",
];

/**
 * buildAdviceHtml()
 * Returns the reusable "🛡️ What should I do?" block that is
 * appended below every analysis result.
 */
function buildAdviceHtml() {
  const items = SAFETY_TIPS.map((tip) => `<li>${tip}</li>`).join("");
  return `
    <div class="advice-box">
      <h3>🛡️ What should I do?</h3>
      <ul>${items}</ul>
      <p class="advice-note">Remember: banks and real companies will never ask for your OTP, password, PIN, or card details.</p>
    </div>`;
}

const DISCLAIMER_HTML = `
  <p class="disclaimer">
    ⚠️ <strong>Educational tool.</strong> This score is based on simple text rules — it describes
    patterns, not facts. LinkLens cannot guarantee that any link or message is safe or dangerous.
  </p>`;

/**
 * showAnalysis(panelId, score, heading, items)
 * Renders the full result panel: score meter, risk badge, verdict,
 * list of findings, safety advice and the honesty disclaimer.
 *
 *   score   – final 0–100 risk score
 *   heading – e.g. "Why does LinkLens think this is suspicious?"
 *   items   – [{ icon, title, quote, tone }] where tone is "warn"|"good"
 */
function showAnalysis(panelId, score, heading, items) {
  const level = getRiskLevel(score);
  const listHtml = items.map((item) => `
    <li class="${item.tone === "good" ? "finding-good" : "finding-warn"}">
      <span class="f-title">${item.icon} ${item.title}</span>
      ${item.quote ? `<span class="f-quote">“${item.quote}”</span>` : ""}
    </li>`).join("");

  $(panelId).innerHTML = `
    <div class="result-head">
      <div>
        <span class="score-num">${score}</span><span class="score-den">/100</span>
        <span class="score-label">Risk Score</span>
      </div>
      <div class="risk-badge ${level.cls}">${level.emoji} ${level.label}</div>
    </div>

    <div class="meter" role="img" aria-label="Risk score ${score} out of 100, ${level.label}">
      <div class="meter-fill ${level.cls}" style="width:${Math.max(score, 4)}%"></div>
    </div>

    <p class="verdict">${level.verdict}</p>

    <h3 class="section-h">${heading}</h3>
    <ul class="findings">${listHtml}</ul>

    ${buildAdviceHtml()}
    ${DISCLAIMER_HTML}`;

  $(panelId).classList.remove("hidden");
  // Give the width transition one frame before animating the meter fill.
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      const fill = document.querySelector(panelId + " .meter-fill");
      if (fill) fill.style.width = Math.max(score, 4) + "%";
    });
  });
}

/* -----------------------------------------------------
   3. LINK ANALYZER
----------------------------------------------------- */

// Attention-grabbing words that phishers love to stuff into URLs.
const SUSPICIOUS_URL_WORDS = [
  "login", "signin", "sign-in", "verify", "verification", "account",
  "security", "secure", "update", "confirm", "bank", "wallet",
  "password", "reward", "prize", "gift", "bonus", "urgent", "invoice",
];

/**
 * findSuspiciousUrlWords(lowerUrl)
 * Returns every suspicious word that appears anywhere in the URL text.
 */
function findSuspiciousUrlWords(lowerUrl) {
  return SUSPICIOUS_URL_WORDS.filter((word) => lowerUrl.includes(word));
}

/**
 * analyzeLink(rawUrl)
 * Applies simple structural rules to a pasted URL and returns:
 *   { score, findings }
 * The URL is NEVER opened or fetched — only its text is inspected.
 *
 * Rules & weights (capped at 100):
 *   • HTTP instead of HTTPS ............ +25
 *   • Unusually long URL ............... +12 / +20 (very long)
 *   • Suspicious words ................. +15 each (max 45)
 *   • Raw IP address instead of domain . +20
 *   • Many nested subdomains ........... +12
 *   • Suspicious characters ............ +10–15 (@, punycode,
 *                                        many hyphens, redirects)
 */
function analyzeLink(rawUrl) {
  const urlText = rawUrl.trim();

  // Nothing to inspect — caller normally validates first, but stay safe.
  if (!urlText) return { score: 0, findings: [] };

  const lower = urlText.toLowerCase();
  let score = 0;

  // Small local helper: award points AND record a human-readable reason.
  const addFinding = (points, text) => {
    if (points > 0) { score += points; return text; }
    return null;
  };

  const findings = [];

  // Rule 1 — Secure connection?
  if (/^http:\/\//i.test(urlText)) {
    findings.push(addFinding(25, "Uses HTTP instead of HTTPS — the connection is not encrypted."));
  } else if (!/^https:\/\//i.test(urlText)) {
    findings.push(addFinding(15, "Does not start with https:// — the connection type is unclear."));
  }

  // Rule 2 — Unusual length?
  if (urlText.length > 140) {
    findings.push(addFinding(20, `Very long URL (${urlText.length} characters) — extra length often hides the real destination.`));
  } else if (urlText.length > 75) {
    findings.push(addFinding(12, `Unusually long URL (${urlText.length} characters) — long addresses can hide tricks.`));
  }

  // Rule 3 — Suspicious words?
  const words = findSuspiciousUrlWords(lower);
  if (words.length > 0) {
    findings.push(addFinding(
      Math.min(words.length * 15, 45),
      `Contains attention-grabbing word${words.length > 1 ? "s" : ""}: “${words.map(escapeHtml).join("”, “")}”.`
    ));
  }

  // Try to read the hostname (works even without a protocol).
  let host = "";
  try {
    const work = /^https?:\/\//i.test(urlText) ? urlText : "http://" + urlText;
    host = new URL(work).hostname.toLowerCase();
  } catch {
    /* Not parseable as a URL — string-based rules above still applied. */
  }

  // Rule 4 — Raw IP address instead of a normal domain?
  if (host && looksLikeIpAddress(host)) {
    findings.push(addFinding(20, "Uses a raw IP address instead of a normal domain name."));
  } else if (host && !looksLikeIpAddress(host)) {
    // Rule 5 — Too many nested subdomains?
    const labels = host.split(".").filter(Boolean);
    if (labels.length >= 4) {
      const extra = labels.length - 2;
      findings.push(addFinding(12, `Many nested subdomains (${extra} extra level${extra > 1 ? "s" : ""}) — the real site may be hiding at the very end.`));
    }
    // Rule 6b — Look-alike domain with lots of hyphens?
    if (countHyphens(host) >= 2) {
      findings.push(addFinding(10, "Domain contains many hyphens — a common trick in fake look-alike domains."));
    }
  }

  // Rule 6 — Suspicious characters.
  if (lower.includes("@")) {
    findings.push(addFinding(15, "Contains “@” — scammers use it to place a fake name in front of the real destination."));
  }
  if (host.includes("xn--")) {
    findings.push(addFinding(10, "Uses encoded (punycode) characters that can imitate real letters."));
  }
  if (/=[^&]*https?:\/\//i.test(urlText)) {
    findings.push(addFinding(10, "Looks like it redirects through another website (open-redirect pattern)."));
  }

  return { score: Math.min(Math.max(score, 0), 100), findings: findings.filter(Boolean) };
}

/**
 * runLinkCheck(rawValue?)
 * Validates input, runs analyzeLink() and renders the panel.
 * Called by the form submit and by demo buttons.
 */
function runLinkCheck(rawValue) {
  const value = (rawValue !== undefined ? rawValue : $("#link-input").value).trim();

  if (!value) {
    const error = $("#link-error");
    error.classList.remove("hidden");
    error.style.animation = "none"; void error.offsetWidth; error.style.animation = "";
    return;
  }
  $("#link-error").classList.add("hidden");
  $("#link-input").value = value;

  const { score, findings } = analyzeLink(value);

  const heading = findings.length > 0
    ? "Why does LinkLens think this is suspicious?"
    : "What LinkLens checked";

  const items = findings.length > 0
    ? findings.map((text) => ({ icon: "⚠️", title: text, quote: "" }))
    : [{
        icon: "✅", title: "No obvious warning signs detected", tone: "good",
        quote: "The link did not match any of LinkLens’ simple warning-sign rules. Remember: this does not prove the site is safe.",
      }];

  showAnalysis("#link-result", score, heading, items);
}

/* -----------------------------------------------------
   4. MESSAGE ANALYZER
----------------------------------------------------- */

/**
 * Each category = one classic scam technique.
 * If any regex matches, the category's weight is added to the score
 * and its friendly explanation is shown to the user.
 */
const MESSAGE_CATEGORIES = [
  {
    id: "urgency", icon: "⏱️", title: "Urgency", weight: 20,
    quote: "The message is trying to make you act quickly.",
    patterns: [/\burgent(?:ly)?\b/i, /\bimmediately\b/i, /\bright now\b/i, /\basap\b/i, /\btime[- ]sensitive\b/i],
  },
  {
    id: "pressure", icon: "⏳", title: "Act-now pressure", weight: 12,
    quote: "Deadlines like “last warning” or “offer expires” push you to decide before thinking.",
    patterns: [/\bact now\b/i, /\bdon'?t delay\b/i, /\blimited time\b/i, /\bexpir(?:es|y|ed|ing)\b/i,
               /\blast (?:chance|warning|notice|reminder)\b/i, /\bfinal (?:warning|notice|reminder)\b/i,
               /\bwithin \d+ (?:hours|minutes|days)\b/i, /\bhurry\b/i],
  },
  {
    id: "threat", icon: "🚨", title: "Threatening language", weight: 14,
    quote: "Scary consequences such as account closure are used to frighten you.",
    patterns: [/\bsuspend(?:ed|sion)?\b/i, /\bblock(?:ed|ing)?\b/i, /\bdeactivat(?:e|ed|ion)\b/i,
               /\bclos(?:e|ed|ing) your account\b/i, /\blegal action\b/i, /\bpolice\b/i, /\bwarrant\b/i,
               /\bbann(?:ed|ing)?\b/i, /\bunusual (?:activity|login|transaction)/i],
  },
  {
    id: "otp", icon: "🔐", title: "Sensitive information", weight: 22,
    quote: "The message asks for information that should be kept private.",
    patterns: [/\botp\b/i, /one[- ]?time (?:password|code|pin)/i, /\bverification code\b/i,
               /\bsecurity code\b/i, /\bpin\b/i, /\bcvv\b/i, /\bcard number\b/i,
               /\bpassword\b/i, /\bpasscode\b/i, /\bpwd\b/i, /\bcredentials\b/i],
  },
  {
    id: "money", icon: "💰", title: "Money request", weight: 14,
    quote: "The message appears to request money.",
    patterns: [/\bsend (?:money|us|me|rs\.?)\b/i, /\bmoney transfer\b/i, /\btransfer (?:money|funds|amount)\b/i,
               /\bgift ?card\b/i, /\bbitcoin\b/i, /\busdt\b/i, /\bcrypto(?:currency)?\b/i,
               /\bwire transfer\b/i, /\bprocessing fee\b/i, /\bkyc fee\b/i, /\bregistration fee\b/i,
               /\bdeposit\b/i, /₹\s?[\d,]{3,}/i, /\$\s?\d{2,}/i],
  },
  {
    id: "reward", icon: "🎁", title: "Fake reward or prize", weight: 12,
    quote: "A prize is promised that is likely too good to be true.",
    patterns: [/\byou(?:'|’| have| ha)? ?won\b/i, /\bselected as (?:the )?winner\b/i, /\bwinner\b/i,
               /\bwinning\b/i, /\blottery\b/i, /\bjackpot\b/i, /\bprize\b/i, /\breward\b/i,
               /\bcashback\b/i, /\blucky draw\b/i, /\bfree (?:gift|iphone|phone|money|trip)\b/i,
               /\bclaim (?:your )?(?:prize|reward|gift)\b/i],
  },
  {
    id: "verify", icon: "🧾", title: "Account verification request", weight: 12,
    quote: "Asking you to “verify” or “update” account details is a classic phishing trick.",
    patterns: [/\bverif(?:y|ies|ied|ication|ying)\b/i, /\bconfirm your (?:identity|account|details|email|number)\b/i,
               /\bupdate your (?:account|details|information|billing|payment)\b/i,
               /\bauthenticate\b/i, /\bvalidate\b/i, /\bkyc\b/i],
  },
  {
    id: "link", icon: "🔗", title: "Suspicious link included", weight: 10,
    quote: "A link is included whose true destination may be hidden.",
    patterns: [/https?:\/\//i, /\bwww\./i, /\bbit\.ly\b/i, /\btinyurl\b/i, /\bt\.co\b/i, /\bis\.gd\b/i,
               /\bshort(?:en|url)/i, /\bclick (?:here|below|the link)/i, /\btap (?:here|the link)/i],
  },
];

/**
 * analyzeMessage(text)
 * Scans the message against every category above and returns:
 *   { score, hits }
 * A small stacking bonus (+10) is added when three or more
 * techniques appear together — a hallmark of fraud messages.
 */
function analyzeMessage(text) {
  let score = 0;
  const hits = [];

  for (const category of MESSAGE_CATEGORIES) {
    if (category.patterns.some((pattern) => pattern.test(text))) {
      score += category.weight;
      hits.push(category);
    }
  }

  if (hits.length >= 3) {
    score += 10;
    hits.push({
      icon: "🧩", title: "Multiple techniques combined", weight: 0,
      quote: "Several scam techniques appear together, which is typical of fraud messages.",
    });
  }

  return { score: Math.min(Math.max(score, 0), 100), hits };
}

/**
 * runMessageCheck(rawValue?)
 * Validates input, runs analyzeMessage() and renders the panel.
 */
function runMessageCheck(rawValue) {
  const value = (rawValue !== undefined ? rawValue : $("#message-input").value).trim();

  if (!value) {
    const error = $("#message-error");
    error.classList.remove("hidden");
    error.style.animation = "none"; void error.offsetWidth; error.style.animation = "";
    return;
  }
  $("#message-error").classList.add("hidden");
  $("#message-input").value = value;

  const { score, hits } = analyzeMessage(value);

  const heading = hits.length > 0
    ? "Warning signs detected:"
    : "What LinkLens checked";

  const items = hits.length > 0
    ? hits.map((hit) => ({ icon: hit.icon, title: hit.title, quote: hit.quote }))
    : [{
        icon: "✅", title: "No obvious warning signs detected", tone: "good",
        quote: "This message did not match any common scam patterns. Remember: new tricks exist — stay alert.",
      }];

  showAnalysis("#message-result", score, heading, items);
}

/* -----------------------------------------------------
   5. DEMO EXAMPLES ("Try LinkLens")
   All values are FICTIONAL and use the reserved ".test"
   domain, which can never point to a real website.
----------------------------------------------------- */

const DEMOS = {
  "link-bad":  { type: "link", value: "http://example-login-verify.test" },
  "link-ok":   { type: "link", value: "https://example-recipes.test/chocolate-cake" },
  "msg-bad":   { type: "message", value: "URGENT: Your account needs verification. Please verify immediately, or your account will be permanently suspended. Confirm here: http://example-login-verify.test" },
  "msg-prize": { type: "message", value: "Hurry! You've been selected as our lucky winner today! Claim your prize within 24 hours: www.example-lucky-winner.test" },
  "msg-ok":    { type: "message", value: "Hi Grandma, dinner is at 7 pm tomorrow. See you there!" },
};

/**
 * useDemo(demoKey)
 * Fills the matching tool with a fictional example, switches to the
 * Check page and runs the analysis so users instantly see a result.
 */
function useDemo(demoKey) {
  const demo = DEMOS[demoKey];
  if (!demo) return;

  switchView("check");

  if (demo.type === "link") {
    $("#link-input").value = demo.value;
    runLinkCheck(demo.value);
    setTimeout(() => $("#link-checker").scrollIntoView({ behavior: "smooth", block: "start" }), 60);
  } else {
    $("#message-input").value = demo.value;
    runMessageCheck(demo.value);
    setTimeout(() => $("#message-checker").scrollIntoView({ behavior: "smooth", block: "start" }), 60);
  }
}

/* -----------------------------------------------------
   6. WIRING EVERYTHING TO THE PAGE
----------------------------------------------------- */

function initDom() {
  // Top navigation (Home / Check / Learn).
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.nav));
  });

  // Hero buttons jump straight to the right tool on the Check page.
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchView("check");
      const targetId = btn.dataset.goto === "link" ? "#link-checker" : "#message-checker";
      setTimeout(() => $(targetId).scrollIntoView({ behavior: "smooth", block: "start" }), 60);
    });
  });

  // Analyze forms (Enter key works too).
  $("#link-form").addEventListener("submit", (event) => {
    event.preventDefault(); // never reload the page
    runLinkCheck();
  });
  $("#message-form").addEventListener("submit", (event) => {
    event.preventDefault();
    runMessageCheck();
  });

  // Demo chips on the home page.
  document.querySelectorAll("[data-demo]").forEach((chip) => {
    chip.addEventListener("click", () => useDemo(chip.dataset.demo));
  });
}

// Run only when a browser DOM exists (keeps the file testable in Node).
if (typeof document !== "undefined") {
  initDom();
}

// Export pure logic for automated tests when running under Node.
if (typeof module !== "undefined" && module.exports) {
  module.exports = { analyzeLink, analyzeMessage, getRiskLevel };
}
