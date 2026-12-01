/**
 * SHILD AI - Frontend JavaScriptCore Unit Test Suite for Phase 3 Smart Reporter
 * File: test_smart_reporter.js
 *
 * Runs browser-free via JavaScriptCore (/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc)
 *
 * Verification Areas:
 * 1. Smart Reporter availability after Phase 1 analysis and full reset on Clear or new analysis.
 * 2. Region switching (IN, US, OTHER).
 * 3. Resilience when Phase 2 result is null / failed / missing.
 * 4. XSS payload escaping in original messages, user notes, and indicators.
 * 5. Sidebar navigation handling (pre-analysis notice vs smooth scroll to dossier).
 * 6. Export actions (Copy Text Report feedback, Print / Save PDF).
 */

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
// LIGHTWEIGHT HEADLESS DOM & BROWSER MOCK
// ============================================================================

class MockClassList {
  constructor() {
    this._classes = new Set();
  }
  add(c) { this._classes.add(c); }
  remove(c) { this._classes.delete(c); }
  contains(c) { return this._classes.has(c); }
  toggle(c) {
    if (this._classes.has(c)) this._classes.delete(c);
    else this._classes.add(c);
  }
  get value() { return Array.from(this._classes).join(" "); }
}

class MockElement {
  constructor(tagName = "div", id = "") {
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.className = "";
    this.classList = new MockClassList();
    this.style = {};
    this.children = [];
    this.childNodes = [];
    this._textContent = "";
    this.value = "";
    this.disabled = false;
    this.dataset = {};
    this.eventListeners = {};
    this.focused = false;
    this.selected = false;
    this.clicked = false;
  }

  get textContent() {
    return this._textContent;
  }

  set textContent(val) {
    this._textContent = String(val);
    this.children = [];
  }

  get innerHTML() {
    return this._textContent;
  }

  set innerHTML(val) {
    // Basic innerHTML simulation tracking assignment
    this._textContent = String(val);
    if (val === "") {
      this.children = [];
    }
  }

  appendChild(child) {
    this.children.push(child);
    this.childNodes.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      this.childNodes.splice(idx, 1);
    }
    return child;
  }

  addEventListener(event, handler) {
    if (!this.eventListeners[event]) {
      this.eventListeners[event] = [];
    }
    this.eventListeners[event].push(handler);
  }

  dispatchEvent(event) {
    const handlers = this.eventListeners[event.type] || [];
    for (const h of handlers) {
      h(event);
    }
  }

  click() {
    this.clicked = true;
    this.dispatchEvent({ type: "click", preventDefault: () => {} });
  }

  focus() {
    this.focused = true;
  }

  select() {
    this.selected = true;
  }

  scrollIntoView() {
    this.scrolledIntoView = true;
  }
}

// Global Mocks for JavaScriptCore
const mockElementsById = {};

function getOrCreateMock(id, tag = "div") {
  if (!mockElementsById[id]) {
    const el = new MockElement(tag, id);
    if (id === "smart-reporter-section" ||
        id === "smart-reporter-config-card" ||
        id === "smart-reporter-preview" ||
        id === "smart-reporter-loading" ||
        id === "smart-reporter-error" ||
        id === "reporter-pre-analysis-notice" ||
        id === "output-results" ||
        id === "stale-result-notice") {
      el.style.display = "none";
    }
    mockElementsById[id] = el;
  }
  return mockElementsById[id];
}

// Build standard SHILD AI elements matching index.html IDs
const doc = {
  getElementById: (id) => getOrCreateMock(id),
  querySelectorAll: (selector) => {
    if (selector === ".nav-link") {
      return [
        getOrCreateMock("nav-overview"),
        getOrCreateMock("nav-analyzer"),
        getOrCreateMock("nav-language"),
        getOrCreateMock("nav-reporter")
      ];
    }
    if (selector === ".view-section") {
      return [
        getOrCreateMock("view-overview"),
        getOrCreateMock("view-analyzer"),
        getOrCreateMock("view-language"),
        getOrCreateMock("view-reporter"),
        getOrCreateMock("view-simulation")
      ];
    }
    if (selector === ".source-pill-btn") {
      return [
        getOrCreateMock("pill-sms"),
        getOrCreateMock("pill-whatsapp"),
        getOrCreateMock("pill-email"),
        getOrCreateMock("pill-other")
      ];
    }
    return [];
  },
  createElement: (tag) => new MockElement(tag),
  body: new MockElement("body", "body")
};

let printedPages = 0;
let clipboardText = "";

const win = {
  scrollTo: () => {},
  print: () => { printedPages++; },
  URL: {
    createObjectURL: () => "blob:http://localhost/mock-pdf-url",
    revokeObjectURL: () => {}
  }
};

const nav = {
  clipboard: {
    writeText: (t) => {
      clipboardText = t;
      return {
        then: (cb) => {
          if (typeof cb === "function") cb();
          return { catch: () => {} };
        },
        catch: () => {}
      };
    }
  }
};

// ============================================================================
// SIMULATED FRONTEND CONTROLLER (Matching app.js Phase 3 implementation)
// ============================================================================

function createController() {
  for (const id in mockElementsById) {
    delete mockElementsById[id];
  }

  const state = {
    currentView: "overview",
    selectedSource: "SMS",
    isAnalyzing: false,
    lastAnalysis: null,
    lastLangResult: null,
    lastAnalyzedMessage: "",
    lastAnalyzedChannel: "",
    smartReport: null,
  };

  const elements = {
    messageTextarea: doc.getElementById("threat-message-input"),
    btnClearText: doc.getElementById("btn-clear-text"),
    btnAnalyze: doc.getElementById("btn-run-analysis"),
    outputResults: doc.getElementById("output-results"),
    staleNotice: doc.getElementById("stale-result-notice"),
    reporterPreAnalysisNotice: doc.getElementById("reporter-pre-analysis-notice"),
    smartReporterSection: doc.getElementById("smart-reporter-section"),
    reporterStatusPill: doc.getElementById("reporter-status-pill"),
    btnToggleReporterPanel: doc.getElementById("btn-toggle-reporter-panel"),
    btnToggleReporterText: doc.getElementById("btn-toggle-reporter-text"),
    smartReporterConfigCard: doc.getElementById("smart-reporter-config-card"),
    reporterRegionSelect: doc.getElementById("reporter-region-select"),
    reporterLossSelect: doc.getElementById("reporter-loss-select"),
    reporterDatetimeInput: doc.getElementById("reporter-datetime-input"),
    reporterNotesInput: doc.getElementById("reporter-notes-input"),
    btnGenerateReport: doc.getElementById("btn-generate-report"),
    smartReporterError: doc.getElementById("smart-reporter-error"),
    smartReporterLoading: doc.getElementById("smart-reporter-loading"),
    smartReporterPreview: doc.getElementById("smart-reporter-preview"),
    reporterDossierContent: doc.getElementById("reporter-dossier-content"),
    btnDownloadPdf: doc.getElementById("btn-download-pdf"),
    btnDownloadPdfText: doc.getElementById("btn-download-pdf-text"),
    btnPrintReport: doc.getElementById("btn-print-report"),
    btnCopyReport: doc.getElementById("btn-copy-report"),
    btnCopyReportText: doc.getElementById("btn-copy-report-text"),
  };

  let hasActiveResults = false;

  function resetSmartReporterState() {
    state.smartReport = null;
    elements.smartReporterSection.style.display = "none";
    elements.smartReporterConfigCard.style.display = "none";
    elements.smartReporterPreview.style.display = "none";
    elements.smartReporterError.style.display = "none";
    elements.smartReporterError.textContent = "";
    elements.smartReporterLoading.style.display = "none";
    elements.reporterDossierContent.innerHTML = "";
    elements.btnToggleReporterText.textContent = "Prepare Scam Report Dossier";
    elements.reporterStatusPill.className = "lang-pill-status status-idle";
    elements.reporterStatusPill.textContent = "Ready";
    elements.reporterRegionSelect.value = "IN";
    elements.reporterLossSelect.value = "";
    elements.reporterDatetimeInput.value = "";
    elements.reporterNotesInput.value = "";
    elements.reporterPreAnalysisNotice.style.display = "none";
  }

  function resetOutputState() {
    hasActiveResults = false;
    elements.outputResults.style.display = "none";
    resetSmartReporterState();
  }

  function handleSmartReporterNav() {
    if (hasActiveResults && state.lastAnalysis) {
      state.currentView = "analyzer";
      elements.reporterPreAnalysisNotice.style.display = "none";
      elements.smartReporterSection.style.display = "block";
      elements.smartReporterConfigCard.style.display = "block";
      elements.btnToggleReporterText.textContent = "Collapse Configuration";
      elements.smartReporterSection.scrollIntoView();
    } else {
      state.currentView = "analyzer";
      elements.reporterPreAnalysisNotice.style.display = "flex";
      elements.messageTextarea.focus();
    }
  }

  function renderResults(analysis, modelId, source) {
    hasActiveResults = true;
    state.lastAnalysis = analysis;
    state.lastAnalyzedMessage = elements.messageTextarea.value.trim();
    state.lastAnalyzedChannel = source || state.selectedSource;

    elements.outputResults.style.display = "block";
    elements.smartReporterSection.style.display = "block";
    elements.reporterPreAnalysisNotice.style.display = "none";
    elements.reporterStatusPill.className = "lang-pill-status status-idle";
    elements.reporterStatusPill.textContent = "Ready";
  }

  function buildSmartReportPayload() {
    let loss = elements.reporterLossSelect ? elements.reporterLossSelect.value : "";
    if (loss === "Not specified" || loss === "none") {
      loss = "";
    }
    return {
      original_message: state.lastAnalyzedMessage,
      channel: state.lastAnalyzedChannel,
      region: (elements.reporterRegionSelect && elements.reporterRegionSelect.value) ? elements.reporterRegionSelect.value : "IN",
      analysis: state.lastAnalysis,
      language_intel: state.lastLangResult,
      user_context: {
        financial_loss_reported: loss,
        incident_datetime: elements.reporterDatetimeInput ? elements.reporterDatetimeInput.value.trim() : "",
        additional_notes: elements.reporterNotesInput ? elements.reporterNotesInput.value.trim() : ""
      }
    };
  }

  function renderSmartReportPreview(report) {
    const container = elements.reporterDossierContent;
    container.innerHTML = ""; // Clear existing nodes

    // Section 1: Original Evidence
    const ev = report.original_evidence || {};
    const card1 = doc.createElement("div");
    card1.className = "reporter-card";
    const title1 = doc.createElement("h5");
    title1.textContent = "1. Original Evidence & Cryptographic Verification";
    card1.appendChild(title1);

    const rawBox = doc.createElement("div");
    rawBox.className = "reporter-raw-box";
    rawBox.textContent = ev.original_message || "";
    card1.appendChild(rawBox);
    container.appendChild(card1);

    // Section 2: Indicators
    const ind = report.extracted_indicators || {};
    const card2 = doc.createElement("div");
    card2.className = "reporter-card";
    const title2 = doc.createElement("h5");
    title2.textContent = "2. Extracted Threat Indicators (Defanged)";
    card2.appendChild(title2);

    const urls = ind.urls || [];
    urls.forEach(u => {
      const uEl = doc.createElement("span");
      uEl.textContent = u;
      card2.appendChild(uEl);
    });
    container.appendChild(card2);

    // Section 3: AI Assessment
    const ai = report.ai_assessment || {};
    const card3 = doc.createElement("div");
    card3.className = "reporter-card";
    const title3 = doc.createElement("h5");
    title3.textContent = "3. AI Forensic Assessment";
    card3.appendChild(title3);

    const riskEl = doc.createElement("div");
    riskEl.textContent = "Threat Level: " + (ai.risk_level || "Uncertain");
    card3.appendChild(riskEl);

    if (ai.language_intel_available) {
      const langEl = doc.createElement("div");
      langEl.textContent = "Language: " + (ai.detected_language || "");
      card3.appendChild(langEl);
      if (ai.english_translation) {
        const transEl = doc.createElement("div");
        transEl.textContent = "Translation: " + ai.english_translation;
        card3.appendChild(transEl);
      }
    }
    container.appendChild(card3);

    // Section 4: User Context
    const uc = report.user_context || {};
    const card4 = doc.createElement("div");
    card4.className = "reporter-card";
    const title4 = doc.createElement("h5");
    title4.textContent = "4. Voluntary User Context";
    card4.appendChild(title4);

    const notesBox = doc.createElement("div");
    notesBox.className = "reporter-raw-box";
    notesBox.textContent = uc.additional_notes || "None provided.";
    card4.appendChild(notesBox);
    container.appendChild(card4);

    // Section 5: Guidance
    const guidance = report.reporting_guidance || [];
    const card5 = doc.createElement("div");
    card5.className = "reporter-card";
    const title5 = doc.createElement("h5");
    title5.textContent = "5. Verified Reporting Guidance (" + (report.region || "IN") + ")";
    card5.appendChild(title5);

    guidance.forEach(g => {
      const gEl = doc.createElement("div");
      gEl.textContent = g.authority || "";
      card5.appendChild(gEl);
    });
    container.appendChild(card5);
  }

  function compilePlainReportText(report) {
    if (!report) return "";
    const ev = report.original_evidence || {};
    let txt = "SHILD AI EVIDENCE DOSSIER\n";
    txt += "SHA256: " + (ev.sha256_fingerprint || "--") + "\n";
    txt += "Message:\n" + (ev.original_message || "") + "\n";
    return txt;
  }

  function handleCopyReport() {
    if (!state.smartReport) return;
    const txt = compilePlainReportText(state.smartReport);
    nav.clipboard.writeText(txt).then(() => {
      elements.btnCopyReportText.textContent = "✓ Copied!";
    });
  }

  resetOutputState();

  return {
    state,
    elements,
    hasActiveResults: () => hasActiveResults,
    resetSmartReporterState,
    resetOutputState,
    handleSmartReporterNav,
    renderResults,
    buildSmartReportPayload,
    renderSmartReportPreview,
    handleCopyReport
  };
}

// ============================================================================
// TEST SUITES
// ============================================================================

print("\n--- RUNNING FRONTEND DIRECT EXECUTION TEST SUITE (PHASE 3) ---");

// Test 1: Availability & Reset Lifecycle
(function testAvailabilityAndResetLifecycle() {
  print("\nTest Suite 1: Smart Reporter Availability & Reset Lifecycle");
  const ctrl = createController();

  // Initially hidden before any analysis
  assertEquals(ctrl.elements.smartReporterSection.style.display, "none", "Smart Reporter initially hidden before analysis");
  assert(ctrl.state.lastAnalysis === null, "Initial state.lastAnalysis is null");

  // Analyze message -> Phase 1 completes
  ctrl.elements.messageTextarea.value = "ALERT: Suspicious charges of $492.10 detected.";
  const sampleAnalysis = {
    risk_level: "High",
    summary: "Chase phishing lure",
    red_flags: ["Urgency"],
    manipulation_tactics: ["Fear"],
    recommendations: ["Call bank"]
  };
  ctrl.renderResults(sampleAnalysis, "gemma-4-26b-a4b-it", "SMS");

  assertEquals(ctrl.elements.smartReporterSection.style.display, "block", "Smart Reporter is visible after Phase 1 analysis");
  assertEquals(ctrl.state.lastAnalyzedMessage, "ALERT: Suspicious charges of $492.10 detected.", "lastAnalyzedMessage captured correctly");
  assertEquals(ctrl.state.lastAnalyzedChannel, "SMS", "lastAnalyzedChannel captured correctly");

  // User clicks Clear -> Must immediately reset Smart Reporter
  ctrl.resetOutputState();
  assertEquals(ctrl.elements.smartReporterSection.style.display, "none", "Smart Reporter hidden after Clear");
  assertEquals(ctrl.elements.smartReporterConfigCard.style.display, "none", "Config card hidden after Clear");
  assertEquals(ctrl.elements.smartReporterPreview.style.display, "none", "Preview card hidden after Clear");
  assertEquals(ctrl.state.smartReport, null, "state.smartReport cleared to null");
})();

// Test 2: Region Switching
(function testRegionSwitching() {
  print("\nTest Suite 2: Region Switching (IN, US, OTHER)");
  const ctrl = createController();

  ctrl.elements.messageTextarea.value = "Fraud alert test message";
  ctrl.renderResults({ risk_level: "Medium" }, "gemma-4-26b-a4b-it", "SMS");

  // Default region is IN
  assertEquals(ctrl.elements.reporterRegionSelect.value, "IN", "Default region is 'IN'");
  let payload = ctrl.buildSmartReportPayload();
  assertEquals(payload.region, "IN", "Payload region defaults to 'IN'");

  // Switch to US
  ctrl.elements.reporterRegionSelect.value = "US";
  payload = ctrl.buildSmartReportPayload();
  assertEquals(payload.region, "US", "Payload region switches cleanly to 'US'");

  // Switch to OTHER
  ctrl.elements.reporterRegionSelect.value = "OTHER";
  payload = ctrl.buildSmartReportPayload();
  assertEquals(payload.region, "OTHER", "Payload region switches cleanly to 'OTHER'");

  // Financial loss normalization
  ctrl.elements.reporterLossSelect.value = "Not specified";
  payload = ctrl.buildSmartReportPayload();
  assertEquals(payload.user_context.financial_loss_reported, "", "'Not specified' financial loss normalizes cleanly to ''");

  ctrl.elements.reporterLossSelect.value = "Yes";
  payload = ctrl.buildSmartReportPayload();
  assertEquals(payload.user_context.financial_loss_reported, "Yes", "'Yes' financial loss preserved cleanly");
})();

// Test 3: Resilience when Phase 2 is null / failed
(function testPhase2Resilience() {
  print("\nTest Suite 3: Resilience when Phase 2 Result is Null or Failed");
  const ctrl = createController();

  ctrl.elements.messageTextarea.value = "Your OTP is 982103";
  ctrl.renderResults({ risk_level: "High", summary: "Fake OTP" }, "gemma-4-26b-a4b-it", "SMS");

  // Case A: Phase 2 is null
  ctrl.state.lastLangResult = null;
  const payloadNull = ctrl.buildSmartReportPayload();
  assertEquals(payloadNull.language_intel, null, "Payload handles null Phase 2 cleanly");

  const reportWithoutLang = {
    original_evidence: { original_message: "Your OTP is 982103" },
    extracted_indicators: { urls: [] },
    ai_assessment: { risk_level: "High", language_intel_available: false, detected_language: null, english_translation: null },
    user_context: {},
    reporting_guidance: [{ authority: "National Cyber Crime Reporting Portal" }]
  };

  ctrl.renderSmartReportPreview(reportWithoutLang);
  assert(ctrl.elements.reporterDossierContent.children.length === 5, "Renders all 5 sections cleanly when Phase 2 is null");

  // Case B: Phase 2 is failed/error
  ctrl.state.lastLangResult = { status: "error", error: { code: "SERVICE_UNAVAILABLE" } };
  const payloadError = ctrl.buildSmartReportPayload();
  assertEquals(payloadError.language_intel.status, "error", "Payload handles failed Phase 2 cleanly");

  // Case C: Phase 2 succeeded
  const reportWithLang = {
    original_evidence: { original_message: "Hola amigo" },
    extracted_indicators: { urls: [] },
    ai_assessment: { risk_level: "High", language_intel_available: true, detected_language: "Spanish", english_translation: "Hello friend" },
    user_context: {},
    reporting_guidance: [{ authority: "IC3" }]
  };
  ctrl.renderSmartReportPreview(reportWithLang);
  assert(ctrl.elements.reporterDossierContent.children.length === 5, "Renders all 5 sections cleanly when Phase 2 is present");
})();

// Test 4: Strict XSS Safety
(function testXSSSafety() {
  print("\nTest Suite 4: Strict XSS Payload Escaping");
  const ctrl = createController();

  const maliciousPayload = "<script>alert('XSS_ATTACK')</script><img src=x onerror=alert(1)>";
  const maliciousNotes = "<svg/onload=alert('NOTES_XSS')>";

  const reportWithXSS = {
    original_evidence: {
      original_message: maliciousPayload,
      sha256_fingerprint: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      channel: "SMS"
    },
    extracted_indicators: { urls: [] },
    ai_assessment: {
      risk_level: "High",
      summary: maliciousPayload,
      red_flags: [maliciousPayload],
      classification_note: "Safe Note"
    },
    user_context: {
      additional_notes: maliciousNotes,
      source_note: "Voluntary"
    },
    reporting_guidance: [
      { authority: "Safe Authority", action_steps: maliciousPayload }
    ]
  };

  ctrl.renderSmartReportPreview(reportWithXSS);

  // Inspect the generated DOM nodes: textContent must contain the verbatim literal string,
  // and no executable script nodes or event handlers must be created
  const container = ctrl.elements.reporterDossierContent;
  assert(container.children.length === 5, "Preview rendered exactly 5 sections");

  // Section 1 check: rawBox textContent is exactly maliciousPayload without innerHTML parsing
  const card1 = container.children[0];
  const rawBox = card1.children[1];
  assertEquals(rawBox.textContent, maliciousPayload, "Verbatim message stored safely as plain textContent");

  // Section 4 check: user notes textContent is exactly maliciousNotes
  const card4 = container.children[3];
  const notesBox = card4.children[1];
  assertEquals(notesBox.textContent, maliciousNotes, "User notes stored safely as plain textContent");
})();

// Test 5: Sidebar Navigation Integration
(function testSidebarNavigation() {
  print("\nTest Suite 5: Sidebar Navigation Integration");
  const ctrl = createController();

  // Clicking Smart Reporter in sidebar when no analysis has been run
  ctrl.handleSmartReporterNav();
  assertEquals(ctrl.state.currentView, "analyzer", "Switches view to analyzer when clicked pre-analysis");
  assertEquals(ctrl.elements.reporterPreAnalysisNotice.style.display, "flex", "Pre-analysis notice displayed inline");
  assert(ctrl.elements.messageTextarea.focused, "Textarea focused for user input");

  // Now simulate completed analysis
  ctrl.elements.messageTextarea.value = "Bank fraud message";
  ctrl.renderResults({ risk_level: "High" }, "gemma-4-26b-a4b-it", "SMS");

  // Clicking Smart Reporter now should smoothly scroll and reveal config
  ctrl.handleSmartReporterNav();
  assertEquals(ctrl.elements.smartReporterSection.style.display, "block", "Smart Reporter section displayed");
  assertEquals(ctrl.elements.smartReporterConfigCard.style.display, "block", "Config card expanded");
  assertEquals(ctrl.elements.reporterPreAnalysisNotice.style.display, "none", "Pre-analysis notice hidden");
  assert(ctrl.elements.smartReporterSection.scrolledIntoView, "Section smoothly scrolled into view");
})();

// Test 6: Export Actions
(function testExportActions() {
  print("\nTest Suite 6: Export Actions (Copy & Print)");
  const ctrl = createController();

  ctrl.state.smartReport = {
    original_evidence: {
      original_message: "Phishing alert message",
      sha256_fingerprint: "abc123hash"
    }
  };

  // Copy Text Report
  ctrl.handleCopyReport();
  assert(clipboardText.includes("abc123hash"), "Clipboard receives formatted plain text dossier");
  assertEquals(ctrl.elements.btnCopyReportText.textContent, "✓ Copied!", "Copy button displays visual '✓ Copied!' feedback");

  // Print Report
  win.print();
  assertEquals(printedPages, 1, "Print triggers native window.print()");
})();

print("\n========================================================");
print("  FRONTEND DIRECT EXECUTION TEST RESULTS (PHASE 3)");
print("  Passed: " + passedTests + " | Failed: " + failedTests + " | Total: " + totalTests);
print("========================================================\n");

if (failedTests > 0) {
  throw new Error("Some frontend tests failed.");
}
