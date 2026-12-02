/**
 * SHILD AI - Frontend JavaScriptCore Unit & Integration Test Suite for Phase 4 Scam Simulation Lab
 * File: test_simulation_lab.js
 *
 * Runs browser-free via JavaScriptCore (/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc)
 */

// No-op timers so jsc exits immediately without waiting on background polling
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
globalThis.setInterval = () => 0;
globalThis.clearInterval = () => {};

let totalTests = 0;
let passedTests = 0;
let failedTests = 0;

function assert(condition, message) {
  totalTests++;
  if (!condition) {
    failedTests++;
    print("  [FAIL] " + message);
    throw new Error("Assertion Failed: " + message);
  }
  passedTests++;
  print("  [PASS] " + message);
}

function assertEquals(actual, expected, message) {
  totalTests++;
  if (actual !== expected) {
    failedTests++;
    const errMsg = (message || "assertEquals failed") + " -> Expected: " + expected + ", Got: " + actual;
    print("  [FAIL] " + errMsg);
    throw new Error(errMsg);
  }
  passedTests++;
  print("  [PASS] " + (message || "Values match: " + expected));
}

// ============================================================================
// HEADLESS DOM MOCK FOR REAL app.js + simulation_scenarios.js INTEGRATION
// ============================================================================

class MockClassList {
  constructor() {
    this._set = new Set();
  }
  add(c) { this._set.add(c); }
  remove(c) { this._set.delete(c); }
  contains(c) { return this._set.has(c); }
  toggle(c) {
    if (this._set.has(c)) this._set.delete(c);
    else this._set.add(c);
  }
}

class MockElement {
  constructor(tagName = "div", id = "") {
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.className = "";
    this.classList = new MockClassList();
    this.style = {};
    this.dataset = {};
    this.attributes = {};
    this.children = [];
    this.listeners = {};
    this.disabled = false;
    this.checked = false;
    this.type = "";
    this.value = "";
    this._textContent = "";
    this._innerHTMLCalls = 0;
  }

  get textContent() {
    return this._textContent;
  }

  set textContent(val) {
    this._textContent = String(val);
    if (val === "") this.children = [];
  }

  get innerHTML() {
    return this._textContent;
  }

  set innerHTML(val) {
    this._innerHTMLCalls++;
    this._textContent = String(val);
    if (val === "") this.children = [];
  }

  setAttribute(k, v) {
    this.attributes[k] = String(v);
  }

  getAttribute(k) {
    return this.attributes[k];
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) this.children.splice(idx, 1);
    return child;
  }

  addEventListener(ev, handler) {
    if (!this.listeners[ev]) this.listeners[ev] = [];
    this.listeners[ev].push(handler);
  }

  dispatchEvent(ev) {
    const list = this.listeners[ev.type] || [];
    for (const fn of list) fn(ev);
  }

  click() {
    this.dispatchEvent({ type: "click", preventDefault: () => {} });
  }

  querySelector(selector) {
    if (selector === "span") {
      for (const ch of this.children) {
        if (ch.tagName === "SPAN") return ch;
      }
      const sp = new MockElement("span");
      this.appendChild(sp);
      return sp;
    }
    return new MockElement("div");
  }

  querySelectorAll() {
    return [];
  }

  focus() {}
  select() {}
  scrollIntoView() {}
}

const mockById = {};
function getEl(id, tag = "div") {
  if (!mockById[id]) {
    const el = new MockElement(tag, id);
    if (id === "sim-workspace" || id === "sim-reveal-card" || id === "sim-summary-card" ||
        id === "sim-mode-badge" || id === "sim-validation-error" ||
        id === "smart-reporter-section" || id === "output-results") {
      el.style.display = "none";
    }
    mockById[id] = el;
  }
  return mockById[id];
}

// Pre-populate required select defaults and interactive elements
getEl("sim-difficulty-select", "select").value = "beginner";
getEl("sim-category-select", "select").value = "all";

const navViews = ["overview", "analyzer", "language", "reporter", "simulation"];
const navLinks = navViews.map(v => {
  const linkId = (v === "reporter" || v === "simulation") ? `nav-link-${v}` : `nav-${v}`;
  const el = getEl(linkId, "a");
  el.dataset.view = v;
  if (v === "overview") el.classList.add("active");
  return el;
});

const viewSections = navViews.map(v => {
  const el = getEl(`view-${v}`, "section");
  if (v === "overview") el.classList.add("active");
  return el;
});

const verdictButtons = ["legitimate", "suspicious", "scam"].map(v => {
  const b = new MockElement("button", `verdict-btn-${v}`);
  b.dataset.verdict = v;
  return b;
});

let domLoadedHandler = null;

// Separate window object so globalThis.print (jsc built-in) is preserved
globalThis.window = {
  setTimeout: globalThis.setTimeout,
  clearTimeout: globalThis.clearTimeout,
  setInterval: globalThis.setInterval,
  clearInterval: globalThis.clearInterval,
  scrollTo: () => {},
  print: () => {},
  URL: { createObjectURL: () => "blob://mock", revokeObjectURL: () => {} }
};

globalThis.navigator = {
  clipboard: { writeText: () => Promise.resolve() }
};

globalThis.fetch = () => Promise.resolve({
  ok: true,
  headers: { get: () => "application/json" },
  json: () => Promise.resolve({ configured: true, status: "ready", model: "gemma-4-26b-a4b-it" })
});

globalThis.document = {
  addEventListener: (ev, fn) => {
    if (ev === "DOMContentLoaded") domLoadedHandler = fn;
  },
  getElementById: (id) => getEl(id),
  querySelectorAll: (sel) => {
    if (sel === ".nav-link") return navLinks;
    if (sel === ".view-section") return viewSections;
    if (sel === ".sim-verdict-btn") return verdictButtons;
    if (sel === ".source-pill-btn") return [];
    return [];
  },
  querySelector: () => new MockElement("div"),
  createElement: (tag) => new MockElement(tag),
  body: getEl("body", "body")
};

// Load real Phase 4 scenarios + real app.js
load("static/js/simulation_scenarios.js");
load("static/js/app.js");

const engine = globalThis.window.SHILD_SIMULATION_SCENARIOS || globalThis.SHILD_SIMULATION_SCENARIOS;

print("\n--- RUNNING FRONTEND TEST SUITE (PHASE 4: SCAM SIMULATION LAB) ---");

// ============================================================================
// SUITE 1: Scenario Bank Completeness & Distribution
// ============================================================================
(function testScenarioBankCompleteness() {
  print("\nTest Suite 1: Scenario Bank Completeness & Balance");
  assert(Boolean(engine), "SHILD_SIMULATION_SCENARIOS exported cleanly");
  assertEquals(engine.SCENARIOS.length, 18, "Scenario bank contains exactly 18 scenarios");

  const requiredCats = [
    "upi_payment",
    "phishing_links",
    "bank_impersonation",
    "job_offers",
    "delivery_scams",
    "investment_crypto",
    "legitimate_baseline"
  ];
  const coveredCats = new Set();

  ["beginner", "intermediate", "advanced"].forEach(diff => {
    const tier = engine.SCENARIOS.filter(s => s.difficulty === diff);
    assertEquals(tier.length, 6, `${diff} tier has exactly 6 scenarios`);
    assertEquals(tier.filter(s => s.correctVerdict === "legitimate").length, 2, `${diff} has 2 legitimate`);
    assertEquals(tier.filter(s => s.correctVerdict === "suspicious").length, 2, `${diff} has 2 suspicious`);
    assertEquals(tier.filter(s => s.correctVerdict === "scam").length, 2, `${diff} has 2 scam`);
  });

  engine.SCENARIOS.forEach(s => {
    coveredCats.add(s.category);
    assertEquals(s.clues.length, 4, `${s.id} has exactly 4 clues`);
    assertEquals(s.clues.filter(c => c.isCorrect).length, 2, `${s.id} has 2 valid clues`);
    assertEquals(s.clues.filter(c => !c.isCorrect).length, 2, `${s.id} has 2 distractors`);
  });

  requiredCats.forEach(cat => {
    assert(coveredCats.has(cat), `Required category covered: ${cat}`);
  });
})();

// ============================================================================
// SUITE 2: Fictional Safety & Zero Clickable Links Audit
// ============================================================================
(function testFictionalSafetyAudit() {
  print("\nTest Suite 2: Fictional Safety Audit");
  engine.SCENARIOS.forEach(s => {
    const serialized = JSON.stringify(s);
    assert(!/https?:\/\//i.test(serialized), `${s.id} contains zero clickable http(s) URLs`);

    const defangedUrls = serialized.match(/hxxps?:\/\/[^\s"'\\]+/gi) || [];
    defangedUrls.forEach(url => {
      assert(/\.(example|test|invalid)(\/|$)/i.test(url), `${s.id} URL uses reserved TLD: ${url}`);
    });

    const atTokens = serialized.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/g) || [];
    atTokens.forEach(tok => {
      const ok = /\.(example|test|invalid)$/i.test(tok) || /@exampleupi$/i.test(tok);
      assert(ok, `${s.id} @token uses reserved suffix: ${tok}`);
    });

    const phones = serialized.match(/\+\d[\d-]{7,}\d/g) || [];
    phones.forEach(ph => {
      const ok = /^\+91-90000-014\d\d$/.test(ph) || /^\+1-555-01\d\d$/.test(ph);
      assert(ok, `${s.id} phone uses reserved fictional prefix: ${ph}`);
    });
  });
})();

// ============================================================================
// SUITE 3: Exact 3x3 Verdict Matrix & Exploit-Proof Clue Scoring
// ============================================================================
(function testScoringEngine() {
  print("\nTest Suite 3: 3x3 Verdict Scoring Matrix & Clamped Clue Scoring");
  const legit = engine.SCENARIOS.find(s => s.correctVerdict === "legitimate");
  const susp = engine.SCENARIOS.find(s => s.correctVerdict === "suspicious");
  const scam = engine.SCENARIOS.find(s => s.correctVerdict === "scam");

  // 3x3 matrix (all 9 cells)
  assertEquals(engine.evaluateSimulationAttempt(legit, "legitimate", []).verdictScore, 60, "Matrix: legitimate -> legitimate = 60");
  assertEquals(engine.evaluateSimulationAttempt(legit, "suspicious", []).verdictScore, 25, "Matrix: legitimate -> suspicious = 25");
  assertEquals(engine.evaluateSimulationAttempt(legit, "scam", []).verdictScore, 0, "Matrix: legitimate -> scam = 0");

  assertEquals(engine.evaluateSimulationAttempt(susp, "suspicious", []).verdictScore, 60, "Matrix: suspicious -> suspicious = 60");
  assertEquals(engine.evaluateSimulationAttempt(susp, "scam", []).verdictScore, 30, "Matrix: suspicious -> scam = 30");
  assertEquals(engine.evaluateSimulationAttempt(susp, "legitimate", []).verdictScore, 0, "Matrix: suspicious -> legitimate = 0");

  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", []).verdictScore, 60, "Matrix: scam -> scam = 60");
  assertEquals(engine.evaluateSimulationAttempt(scam, "suspicious", []).verdictScore, 25, "Matrix: scam -> suspicious = 25");
  assertEquals(engine.evaluateSimulationAttempt(scam, "legitimate", []).verdictScore, 0, "Matrix: scam -> legitimate = 0");

  // Clue scoring (+20 valid, -10 distractor, deduplicated, clamped [0, 40])
  const validClues = scam.clues.filter(c => c.isCorrect).map(c => c.id);
  const badClues = scam.clues.filter(c => !c.isCorrect).map(c => c.id);
  const allClues = scam.clues.map(c => c.id);

  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", validClues).clueScore, 40, "2 valid clues = 40 pts");
  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", [validClues[0]]).clueScore, 20, "1 valid clue = 20 pts");
  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", [validClues[0], validClues[0]]).clueScore, 20, "Duplicate clue IDs deduplicated to 20 pts");
  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", allClues).clueScore, 20, "All 4 clues selected yields 20 pts (< 40)");
  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", badClues).clueScore, 0, "Only 2 distractors clamped at 0 pts");
  assertEquals(engine.evaluateSimulationAttempt(scam, "scam", ["nonexistent_id"]).clueScore, 0, "Invalid clue ID ignored = 0 pts");
})();

// ============================================================================
// SUITE 4: Session Filtering, Summary Metrics & Retry Missed Queue
// ============================================================================
(function testSessionSelectionAndSummary() {
  print("\nTest Suite 4: Session Selection, Metrics & Retry Missed");
  let seed = 0.42;
  const detRng = () => {
    seed = (seed * 9301 + 49297) % 233280;
    return seed / 233280;
  };

  const session = engine.selectSessionScenarios("intermediate", "all", detRng);
  assertEquals(session.length, 6, "Intermediate 'all' session selects 6 scenarios");

  const filtered = engine.selectSessionScenarios("beginner", "upi_payment", detRng);
  assert(filtered.length >= 2, "Category filter falls back across tiers to return >= 2 scenarios");
  filtered.forEach(s => assertEquals(s.category, "upi_payment", "Filtered scenario matches category upi_payment"));

  const attempts = [
    engine.evaluateSimulationAttempt(session.find(s => s.correctVerdict === "scam"), "scam", session.find(s => s.correctVerdict === "scam").clues.filter(c => c.isCorrect).map(c => c.id)), // 100
    engine.evaluateSimulationAttempt(session.find(s => s.correctVerdict === "suspicious"), "suspicious", []), // 60
    engine.evaluateSimulationAttempt(session.find(s => s.correctVerdict === "legitimate"), "legitimate", []), // 60
    engine.evaluateSimulationAttempt(session.filter(s => s.correctVerdict === "scam")[1], "legitimate", []) // 0 -> missed (<60)
  ];

  const summary = engine.computeSessionSummary(attempts);
  assertEquals(summary.totalPoints, 220, "Total points summed accurately (100+60+60+0 = 220)");
  assertEquals(summary.maxPoints, 400, "Max points calculated accurately (400)");
  assertEquals(summary.percentage, 55, "Percentage calculated accurately (55%)");
  assertEquals(summary.threatCatchRate, 67, "Threat Catch Rate (2 exact out of 3 threats = 67%)");
  assertEquals(summary.legitimateAccuracy, 100, "Legitimate Accuracy (1 exact out of 1 = 100%)");
  assertEquals(summary.missedScenarioIds.length, 1, "Exactly 1 missed scenario (<60 pts) flagged");
})();

// ============================================================================
// SUITE 5: Live app.js DOM Flow, State Isolation & XSS Escaping
// ============================================================================
(function testAppJsIntegrationAndIsolation() {
  print("\nTest Suite 5: app.js DOM Flow, Phase 1-3 Isolation & XSS Safety");
  assert(typeof domLoadedHandler === "function", "DOMContentLoaded handler registered by app.js");
  domLoadedHandler();

  // Seed simulated active Phase 1-3 state in DOM before navigating to Simulation Lab
  const analyzerInput = getEl("threat-message-input");
  const outputResults = getEl("output-results");
  const smartReporterSec = getEl("smart-reporter-section");
  analyzerInput.value = "ALERT: Urgent debit alert test";
  outputResults.style.display = "block";
  smartReporterSec.style.display = "block";

  // Switch view to Simulation Lab via #nav-link-simulation click
  getEl("nav-link-simulation").click();
  assert(getEl("view-simulation").classList.contains("active"), "#view-simulation becomes active");
  assert(!getEl("view-analyzer").classList.contains("active"), "#view-analyzer deactivated on view switch");
  assertEquals(getEl("breadcrumb-active").textContent, "Scam Simulation Lab", "Breadcrumb updated cleanly");

  // Verify Phase 1-3 state was NOT wiped on view switch
  assertEquals(analyzerInput.value, "ALERT: Urgent debit alert test", "Analyzer textarea preserved across view switch");
  assertEquals(outputResults.style.display, "block", "Analyzer #output-results preserved across view switch");
  assertEquals(smartReporterSec.style.display, "block", "Smart Reporter section preserved across view switch");

  // Start Training Session
  getEl("sim-difficulty-select").value = "beginner";
  getEl("sim-category-select").value = "all";
  getEl("btn-sim-start").click();

  assertEquals(getEl("sim-intro-card").style.display, "none", "Intro card hidden when session starts");
  assertEquals(getEl("sim-workspace").style.display, "block", "Simulation workspace shown");
  assertEquals(getEl("sim-progress-text").textContent, "Scenario 1 of 6", "Progress displays Scenario 1 of 6");

  // Submitting without verdict displays inline validation notice
  getEl("btn-sim-submit").click();
  assertEquals(getEl("sim-validation-error").style.display, "block", "Missing verdict shows validation error");
  assertEquals(getEl("sim-reveal-card").style.display, "none", "Reveal card stays hidden on invalid submit");

  // Select verdict + clues, submit, verify reveal & complete all 6 scenarios
  for (let i = 0; i < 6; i++) {
    verdictButtons[2].click(); // Pick "scam"
    const clueLabels = getEl("sim-clues-list").children;
    assertEquals(clueLabels.length, 4, `Scenario ${i + 1} renders 4 clue checkboxes`);
    getEl("btn-sim-submit").click();
    assertEquals(getEl("sim-reveal-card").style.display, "block", `Scenario ${i + 1} shows forensic reveal`);
    getEl("btn-sim-next").click();
  }

  assertEquals(getEl("sim-workspace").style.display, "none", "Workspace hidden after final scenario");
  assertEquals(getEl("sim-summary-card").style.display, "block", "End-of-session summary card shown");
  assert(!getEl("btn-sim-retry-missed").disabled, "Retry Missed button enabled when missed scenarios exist");

  // Clicking Retry Missed Scenarios queues only missed scenarios
  getEl("btn-sim-retry-missed").click();
  assertEquals(getEl("sim-workspace").style.display, "block", "Retry Missed launches workspace");
  assertEquals(getEl("sim-mode-badge").style.display, "inline-block", "Retry mode badge displayed");

  // XSS Escaping Verification on Simulation DOM rendering
  const xssPayload = "<script>alert('XSS')</script><img src=x onerror=alert(2)>";
  const xssScenario = {
    id: "sim_xss_test",
    difficulty: "beginner",
    category: "phishing_links",
    categoryLabel: "Phishing & Lookalike Domains",
    channel: "SMS",
    sender: xssPayload,
    timestamp: "Now",
    message: xssPayload,
    correctVerdict: "scam",
    clues: [
      { id: "x1", text: xssPayload, isCorrect: true },
      { id: "x2", text: "Valid indicator", isCorrect: true },
      { id: "x3", text: "Distractor 1", isCorrect: false },
      { id: "x4", text: "Distractor 2", isCorrect: false }
    ],
    explanation: {
      summary: xssPayload,
      tactics: [xssPayload],
      redFlags: [xssPayload],
      safeAction: xssPayload
    }
  };

  const origSelect = engine.selectSessionScenarios;
  engine.selectSessionScenarios = () => [xssScenario];
  getEl("btn-sim-start").click();
  engine.selectSessionScenarios = origSelect;

  assertEquals(getEl("sim-card-message").textContent, xssPayload, "XSS message rendered safely via textContent");
  assertEquals(getEl("sim-card-message")._innerHTMLCalls, 0, "Zero innerHTML calls on sim-card-message");
  assertEquals(getEl("sim-card-sender").textContent, xssPayload, "XSS sender rendered safely via textContent");
  assertEquals(getEl("sim-clues-list")._innerHTMLCalls, 0, "Zero innerHTML calls on sim-clues-list");

  verdictButtons[2].click();
  getEl("btn-sim-submit").click();
  assertEquals(getEl("sim-reveal-summary").textContent, xssPayload, "XSS explanation summary rendered via textContent");
  assertEquals(getEl("sim-reveal-clues")._innerHTMLCalls, 0, "Zero innerHTML calls on sim-reveal-clues");

  // Switch back to Threat Analyzer and verify Phase 1-3 data STILL intact
  getEl("nav-analyzer").click();
  assert(getEl("view-analyzer").classList.contains("active"), "Switched back to #view-analyzer");
  assertEquals(analyzerInput.value, "ALERT: Urgent debit alert test", "Analyzer input still intact after simulation");
  assertEquals(smartReporterSec.style.display, "block", "Smart Reporter section still intact after simulation");
})();

// ============================================================================
// SUITE 6: Single-Category Summary Edge Cases (null, 'N/A', NaN/Infinity)
// ============================================================================
(function testSingleCategorySummaryEdgeCases() {
  print("\nTest Suite 6: Single-Category Summary Edge Cases (null, N/A, NaN/Infinity)");

  function assertSummarySafe(summaryObj, domElements, label) {
    ["totalAttempts", "totalPoints", "maxPoints", "percentage", "threatCount", "legitimateCount"].forEach(k => {
      const v = summaryObj[k];
      assert(typeof v === "number" && !Number.isNaN(v) && Number.isFinite(v), `${label}: ${k} is finite number (${v})`);
    });
    ["threatCatchRate", "legitimateAccuracy"].forEach(k => {
      const v = summaryObj[k];
      assert(v === null || (typeof v === "number" && !Number.isNaN(v) && Number.isFinite(v)), `${label}: ${k} is null or finite number (${v})`);
    });
    Object.values(summaryObj.categoryBreakdown || {}).forEach(cb => {
      ["attempts", "totalPoints", "maxPoints", "percentage", "exactMatches"].forEach(k => {
        const v = cb[k];
        assert(typeof v === "number" && !Number.isNaN(v) && Number.isFinite(v), `${label}: categoryBreakdown.${cb.category}.${k} finite (${v})`);
      });
    });
    if (Array.isArray(domElements)) {
      domElements.forEach(el => {
        const txt = String(el.textContent || "");
        assert(!txt.includes("NaN") && !txt.includes("Infinity"), `${label}: DOM #${el.id} text clean ('${txt}')`);
      });
    }
  }

  // Case A: Single-category threat-only drill (upi_payment -> 0 legitimate scenarios)
  getEl("nav-link-simulation").click();
  getEl("sim-difficulty-select").value = "beginner";
  getEl("sim-category-select").value = "upi_payment";
  getEl("btn-sim-start").click();

  const upiScenarios = engine.selectSessionScenarios("beginner", "upi_payment");
  const upiAttempts = upiScenarios.map(s => engine.evaluateSimulationAttempt(s, s.correctVerdict, []));
  const upiSummary = engine.computeSessionSummary(upiAttempts);

  assertEquals(upiSummary.legitimateCount, 0, "Threat-only drill reports legitimateCount === 0");
  assertEquals(upiSummary.legitimateAccuracy, null, "Threat-only drill returns legitimateAccuracy === null");

  // Drive UI through the full threat-only session
  const progParts = getEl("sim-progress-text").textContent.match(/Scenario \d+ of (\d+)/);
  const upiCount = progParts ? parseInt(progParts[1], 10) : 0;
  assert(upiCount >= 2, "Single-category threat-only drill loads >= 2 scenarios");
  for (let i = 0; i < upiCount; i++) {
    verdictButtons[2].click(); // Pick "scam"
    getEl("btn-sim-submit").click();
    getEl("btn-sim-next").click();
  }

  assertEquals(getEl("sim-summary-legit-rate").textContent, "N/A", "Threat-only UI displays 'N/A' for Legitimate Accuracy");
  assert(getEl("sim-summary-threat-rate").textContent.endsWith("%"), "Threat-only UI displays percentage for Threat Catch Rate");
  assertSummarySafe(upiSummary, [
    getEl("sim-summary-score"),
    getEl("sim-summary-pct"),
    getEl("sim-summary-threat-rate"),
    getEl("sim-summary-legit-rate")
  ], "Threat-only");

  // Case B: Single-category legitimate-only drill (legitimate_baseline -> 0 threat scenarios)
  getEl("sim-difficulty-select").value = "beginner";
  getEl("sim-category-select").value = "legitimate_baseline";
  getEl("btn-sim-start").click();

  const legitScenarios = engine.selectSessionScenarios("beginner", "legitimate_baseline");
  const legitAttempts = legitScenarios.map(s => engine.evaluateSimulationAttempt(s, "legitimate", []));
  const legitSummary = engine.computeSessionSummary(legitAttempts);

  assertEquals(legitSummary.threatCount, 0, "Legitimate-only drill reports threatCount === 0");
  assertEquals(legitSummary.threatCatchRate, null, "Legitimate-only drill returns threatCatchRate === null");

  const legitParts = getEl("sim-progress-text").textContent.match(/Scenario \d+ of (\d+)/);
  const legitCount = legitParts ? parseInt(legitParts[1], 10) : 0;
  assert(legitCount >= 2, "Single-category legitimate_baseline drill loads >= 2 scenarios");
  for (let i = 0; i < legitCount; i++) {
    verdictButtons[0].click(); // Pick "legitimate"
    getEl("btn-sim-submit").click();
    getEl("btn-sim-next").click();
  }

  assertEquals(getEl("sim-summary-threat-rate").textContent, "N/A", "Legitimate-only UI displays 'N/A' for Threat Catch Rate");
  assertEquals(getEl("sim-summary-legit-rate").textContent, "100%", "Legitimate-only UI displays '100%' for Legitimate Accuracy");
  assertSummarySafe(legitSummary, [
    getEl("sim-summary-score"),
    getEl("sim-summary-pct"),
    getEl("sim-summary-threat-rate"),
    getEl("sim-summary-legit-rate")
  ], "Legitimate-only");

  // Case C: Empty & partial attempt inputs never produce NaN or Infinity
  const emptySummary = engine.computeSessionSummary([]);
  assertEquals(emptySummary.totalPoints, 0, "Empty summary totalPoints === 0");
  assertEquals(emptySummary.percentage, 0, "Empty summary percentage === 0");
  assertEquals(emptySummary.threatCatchRate, null, "Empty summary threatCatchRate === null");
  assertEquals(emptySummary.legitimateAccuracy, null, "Empty summary legitimateAccuracy === null");
  assertSummarySafe(emptySummary, null, "Empty-attempts");

  const partialSummary = engine.computeSessionSummary([{ totalScore: undefined, category: "upi_payment" }]);
  assertEquals(partialSummary.totalPoints, 0, "Partial attempt undefined score defaults safely to 0");
  assertSummarySafe(partialSummary, null, "Partial-attempts");
})();

print("\n========================================================");
print("  FRONTEND TEST RESULTS (PHASE 4: SCAM SIMULATION LAB)");
print("  Passed: " + passedTests + " | Failed: " + failedTests + " | Total: " + totalTests);
print("========================================================\n");

if (failedTests > 0) {
  throw new Error("Some Phase 4 tests failed.");
}
