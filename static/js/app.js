/**
 * SHILD AI - Frontend Controller & Forensic Intelligence Client
 * Tagline: "Think Before You Trust."
 * Powered by Google Gemma 4 (gemma-4-26b-a4b-it)
 */

document.addEventListener("DOMContentLoaded", () => {
  // -------------------------------------------------------------------------
  // State Management
  // -------------------------------------------------------------------------
  const state = {
    currentView: "overview",
    selectedSource: "SMS",
    isAnalyzing: false,
    systemStatus: null,
    lastAnalysis: null,
    lastLangResult: null,
    lastAnalyzedMessage: "",
    lastAnalyzedChannel: "",
    smartReport: null,
  };

  // Sample Messages for One-Click Testing
  const SAMPLE_MESSAGES = {
    sms: {
      source: "SMS",
      text: "ALERT: Your Chase checking debit card has been temporarily suspended due to 2 unauthorized charges of $492.10. Verify your identity within 15 minutes to avoid permanent closure: https://chase-security-verify-auth7.com/id/98213"
    },
    whatsapp: {
      source: "WhatsApp",
      text: "Hola amigo! Somos de Global Media Promotion. Tu perfil de WhatsApp fue preseleccionado para empleo remoto de medio tiempo. Solo debes dar 'like' a videos de YouTube y calificar tiendas. Pagamos $250-$600 diarios en USDT. Para activar tu cuenta de tareas, deposita $30 de garantía con nuestra tesorera en Telegram @global_task_maria."
    },
    email: {
      source: "Email",
      text: "Subject: URGENT REQUEST - STRICTLY CONFIDENTIAL\n\nI am currently in an urgent off-site board negotiation and cannot answer voice calls. I need you to purchase 5 Apple gift cards ($500 each) for an emergency client closing gift right now. Please scratch the back, take clear photos of the codes, and reply directly to this email. Treat this with maximum confidentiality and speed."
    }
  };

  // Channel-Specific Guidance Placeholders
  const CHANNEL_PLACEHOLDERS = {
    SMS: "Paste your SMS message here.",
    WhatsApp: "Paste your WhatsApp message here.",
    Email: "Paste your email subject and body here.",
    Other: "Paste your message content here."
  };

  // -------------------------------------------------------------------------
  // DOM Elements
  // -------------------------------------------------------------------------
  const elements = {
    // Navigation
    navLinks: document.querySelectorAll(".nav-link"),
    views: document.querySelectorAll(".view-section"),
    breadcrumbActive: document.getElementById("breadcrumb-active"),
    btnHeroAnalyze: document.getElementById("btn-hero-analyze"),
    
    // Status
    statusDot: document.getElementById("status-dot"),
    statusText: document.getElementById("status-text"),
    statusModel: document.getElementById("status-model"),
    
    // Analyzer Controls
    sourcePills: document.querySelectorAll(".source-pill-btn"),
    messageTextarea: document.getElementById("threat-message-input"),
    charCount: document.getElementById("char-count"),
    btnClearText: document.getElementById("btn-clear-text"),
    btnPasteSample: document.getElementById("btn-paste-sample"),
    btnAnalyze: document.getElementById("btn-run-analysis"),
    
    // Analyzer Output States
    outputEmpty: document.getElementById("output-empty-state"),
    outputLoading: document.getElementById("output-loading-state"),
    outputError: document.getElementById("output-error-state"),
    outputResults: document.getElementById("output-results"),
    
    // Loading State Texts
    loadingTextSub: document.getElementById("loading-text-sub"),
    
    // Error Fields
    errorTitle: document.getElementById("error-title"),
    errorMessage: document.getElementById("error-message"),
    errorCode: document.getElementById("error-code"),
    errorDetails: document.getElementById("error-details"),
    
    // Result Fields
    riskBanner: document.getElementById("risk-banner"),
    riskIconWrap: document.getElementById("risk-icon-wrap"),
    riskTitle: document.getElementById("risk-title"),
    riskDesc: document.getElementById("risk-desc"),
    riskBadge: document.getElementById("risk-badge"),
    resultSummary: document.getElementById("result-summary"),
    redFlagsList: document.getElementById("red-flags-list"),
    tacticsContainer: document.getElementById("tactics-container"),
    recommendationsList: document.getElementById("recommendations-list"),
    provenanceModel: document.getElementById("provenance-model"),
    provenanceTimestamp: document.getElementById("provenance-timestamp"),
    provenanceChannel: document.getElementById("provenance-channel"),

    // Invalidation & Recovery
    staleNotice: document.getElementById("stale-result-notice"),
    staleNoticeText: document.getElementById("stale-notice-text"),
    btnRetry: document.getElementById("btn-retry-analysis"),

    // Language Intelligence (Phase 2)
    langIntelSection: document.getElementById("lang-intel-section"),
    langBadgeStatus: document.getElementById("lang-badge-status"),
    langIntelLoading: document.getElementById("lang-intel-loading"),
    langIntelError: document.getElementById("lang-intel-error"),
    langErrorTitle: document.getElementById("lang-error-title"),
    langErrorCode: document.getElementById("lang-error-code"),
    langErrorMessage: document.getElementById("lang-error-message"),
    langErrorDetails: document.getElementById("lang-error-details"),
    btnRetryLangIntel: document.getElementById("btn-retry-lang-intel"),
    langIntelContent: document.getElementById("lang-intel-content"),
    langMetaBar: document.querySelector(".lang-meta-bar"),
    langDetectedName: document.getElementById("lang-detected-name"),
    langDetectedCode: document.getElementById("lang-detected-code"),
    langConfidencePill: document.getElementById("lang-confidence-pill"),
    langEntityStatusPill: document.getElementById("lang-entity-status-pill"),
    langEntityAlert: document.getElementById("lang-entity-alert"),
    langEntityMismatchesList: document.getElementById("lang-entity-mismatches-list"),
    langOriginalCard: document.getElementById("lang-original-card"),
    langOriginalCardTitle: document.getElementById("lang-original-card-title"),
    langOriginalChannel: document.getElementById("lang-original-channel"),
    langOriginalText: document.getElementById("lang-original-text"),
    langComparisonGrid: document.getElementById("lang-comparison-grid"),
    langTranslatedCard: document.getElementById("lang-translated-card"),
    langTranslationTypeBadge: document.getElementById("lang-translation-type-badge"),
    langTranslationBanner: document.getElementById("lang-translation-banner"),
    langTranslatedText: document.getElementById("lang-translated-text"),
    langDiscrepancyNotice: document.getElementById("lang-discrepancy-notice"),
    langPhrasesCard: document.getElementById("lang-phrases-card"),
    langPhrasesCount: document.getElementById("lang-phrases-count"),
    langPhrasesList: document.getElementById("lang-phrases-list"),
    langPhrasesEmpty: document.getElementById("lang-phrases-empty"),
    langWarningsContainer: document.getElementById("lang-warnings-container"),
    langWarningsList: document.getElementById("lang-warnings-list"),

    // Smart Reporter (Phase 3)
    navLinkReporter: document.getElementById("nav-link-reporter"),
    reporterPreAnalysisNotice: document.getElementById("reporter-pre-analysis-notice"),
    smartReporterSection: document.getElementById("smart-reporter-section"),
    reporterStatusPill: document.getElementById("reporter-status-pill"),
    btnToggleReporterPanel: document.getElementById("btn-toggle-reporter-panel"),
    btnToggleReporterText: document.getElementById("btn-toggle-reporter-text"),
    smartReporterConfigCard: document.getElementById("smart-reporter-config-card"),
    reporterRegionSelect: document.getElementById("reporter-region-select"),
    reporterLossSelect: document.getElementById("reporter-loss-select"),
    reporterDatetimeInput: document.getElementById("reporter-datetime-input"),
    reporterNotesInput: document.getElementById("reporter-notes-input"),
    btnGenerateReport: document.getElementById("btn-generate-report"),
    smartReporterError: document.getElementById("smart-reporter-error"),
    smartReporterLoading: document.getElementById("smart-reporter-loading"),
    smartReporterLoadingText: document.getElementById("smart-reporter-loading-text"),
    smartReporterPreview: document.getElementById("smart-reporter-preview"),
    reporterDossierContent: document.getElementById("reporter-dossier-content"),
    btnDownloadPdf: document.getElementById("btn-download-pdf"),
    btnDownloadPdfText: document.getElementById("btn-download-pdf-text"),
    btnPrintReport: document.getElementById("btn-print-report"),
    btnCopyReport: document.getElementById("btn-copy-report"),
    btnCopyReportText: document.getElementById("btn-copy-report-text"),

    // Scam Simulation Lab (Phase 4)
    navLinkSimulation: document.getElementById("nav-link-simulation"),
    simDifficultySelect: document.getElementById("sim-difficulty-select"),
    simCategorySelect: document.getElementById("sim-category-select"),
    btnSimStart: document.getElementById("btn-sim-start"),
    simIntroCard: document.getElementById("sim-intro-card"),
    simWorkspace: document.getElementById("sim-workspace"),
    simProgressText: document.getElementById("sim-progress-text"),
    simModeBadge: document.getElementById("sim-mode-badge"),
    simScenarioMeta: document.getElementById("sim-scenario-meta"),
    simRunningScore: document.getElementById("sim-running-score"),
    simProgressBarFill: document.getElementById("sim-progress-bar-fill"),
    simCardChannel: document.getElementById("sim-card-channel"),
    simCardTimestamp: document.getElementById("sim-card-timestamp"),
    simCardSender: document.getElementById("sim-card-sender"),
    simCardMessage: document.getElementById("sim-card-message"),
    simAssessmentCard: document.getElementById("sim-assessment-card"),
    simVerdictButtons: document.querySelectorAll(".sim-verdict-btn"),
    simCluesList: document.getElementById("sim-clues-list"),
    simValidationError: document.getElementById("sim-validation-error"),
    btnSimSubmit: document.getElementById("btn-sim-submit"),
    simRevealCard: document.getElementById("sim-reveal-card"),
    simRevealBanner: document.getElementById("sim-reveal-banner"),
    simRevealStatusTitle: document.getElementById("sim-reveal-status-title"),
    simRevealVerdictCompare: document.getElementById("sim-reveal-verdict-compare"),
    simRevealPoints: document.getElementById("sim-reveal-points"),
    simRevealBreakdown: document.getElementById("sim-reveal-breakdown"),
    simRevealSummary: document.getElementById("sim-reveal-summary"),
    simRevealClues: document.getElementById("sim-reveal-clues"),
    simRevealTactics: document.getElementById("sim-reveal-tactics"),
    simRevealRedflags: document.getElementById("sim-reveal-redflags"),
    simRevealSafeAction: document.getElementById("sim-reveal-safe-action"),
    btnSimNext: document.getElementById("btn-sim-next"),
    btnSimNextText: document.getElementById("btn-sim-next-text"),
    simSummaryCard: document.getElementById("sim-summary-card"),
    simSummaryScore: document.getElementById("sim-summary-score"),
    simSummaryPct: document.getElementById("sim-summary-pct"),
    simSummaryThreatRate: document.getElementById("sim-summary-threat-rate"),
    simSummaryLegitRate: document.getElementById("sim-summary-legit-rate"),
    simSummaryCategories: document.getElementById("sim-summary-categories"),
    simSummaryReviewList: document.getElementById("sim-summary-review-list"),
    btnSimRetryMissed: document.getElementById("btn-sim-retry-missed"),
    btnSimRestart: document.getElementById("btn-sim-restart"),
  };

  // -------------------------------------------------------------------------
  // Helper: HTML Sanitization (Prevents XSS)
  // -------------------------------------------------------------------------
  function escapeHtml(str) {
    if (!str) return "";
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  // -------------------------------------------------------------------------
  // View Routing & Navigation
  // -------------------------------------------------------------------------
  function switchView(viewName) {
    state.currentView = viewName;
    
    // Update navigation links
    elements.navLinks.forEach(link => {
      if (link.dataset.view === viewName) {
        link.classList.add("active");
      } else {
        link.classList.remove("active");
      }
    });

    // Update views visibility
    elements.views.forEach(view => {
      if (view.id === `view-${viewName}`) {
        view.classList.add("active");
      } else {
        view.classList.remove("active");
      }
    });

    // Update Breadcrumb
    const titles = {
      overview: "Command Center Overview",
      analyzer: "AI Scam Analyzer",
      language: "Language Intelligence",
      reporter: "Smart Reporter",
      simulation: "Scam Simulation Lab"
    };
    if (elements.breadcrumbActive) {
      elements.breadcrumbActive.textContent = titles[viewName] || "Command Center";
    }

    // Scroll to top of content area
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  // Setup navigation event listeners
  elements.navLinks.forEach(link => {
    link.addEventListener("click", (e) => {
      e.preventDefault();
      const targetView = link.dataset.view;
      if (targetView === "reporter") {
        handleSmartReporterNav();
        return;
      }
      if (targetView) {
        switchView(targetView);
      }
    });
  });

  if (elements.btnHeroAnalyze) {
    elements.btnHeroAnalyze.addEventListener("click", () => {
      switchView("analyzer");
    });
  }

  // -------------------------------------------------------------------------
  // Stale Invalidation & Output State Reset
  // -------------------------------------------------------------------------
  let currentRequestId = 0;
  let activeAbortController = null;
  let lastAnalyzedMessage = "";
  let lastAnalyzedSource = "";
  let hasActiveResults = false;

  // Phase 2 Language Intelligence State
  let currentLangRequestId = 0;
  let activeLangAbortController = null;
  let isLangAnalyzing = false;
  let lastLangAnalyzedMessage = "";
  let lastLangAnalyzedSource = "";
  let activeLangResult = null;
  let activeLangError = null;

  function resetOutputState() {
    // Safely abort any in-flight Phase 1 analysis and invalidate late responses
    if (activeAbortController) {
      activeAbortController.abort();
    }
    currentRequestId++;
    if (state.isAnalyzing) {
      setLoadingState(false);
    }

    hasActiveResults = false;
    lastAnalyzedMessage = "";
    lastAnalyzedSource = "";
    if (elements.staleNotice) elements.staleNotice.style.display = "none";
    if (elements.outputResults) {
      elements.outputResults.classList.remove("is-stale");
      elements.outputResults.style.display = "none";
    }
    if (elements.outputLoading) elements.outputLoading.style.display = "none";
    if (elements.outputError) elements.outputError.style.display = "none";
    if (elements.outputEmpty) elements.outputEmpty.style.display = "flex";

    // Reset Phase 2 Language Intelligence State
    resetLangIntelState();

    // Reset Phase 3 Smart Reporter State
    resetSmartReporterState();
  }

  function checkStaleState() {
    if (!hasActiveResults && !activeLangResult) return;
    const currentMsg = elements.messageTextarea ? elements.messageTextarea.value.trim() : "";
    const currentSource = state.selectedSource;

    // If message is cleared back to empty, immediately return to initial empty state
    if (!currentMsg) {
      resetOutputState();
      return;
    }

    const msgChanged = (currentMsg !== lastAnalyzedMessage);
    const sourceChanged = (currentSource !== lastAnalyzedSource);

    if (msgChanged || sourceChanged) {
      if (elements.outputResults) {
        elements.outputResults.classList.add("is-stale");
      }
      if (elements.staleNotice && elements.staleNoticeText) {
        let reason = "Message input modified";
        if (msgChanged && sourceChanged) {
          reason = `Message modified and channel changed to ${currentSource}`;
        } else if (sourceChanged) {
          reason = `Channel changed from ${lastAnalyzedSource} to ${currentSource}`;
        }
        elements.staleNoticeText.textContent = `${reason}. Click "Analyze with Gemma 4" to re-evaluate.`;
        elements.staleNotice.style.display = "flex";
      }
      if (elements.provenanceTimestamp) {
        elements.provenanceTimestamp.textContent = `[STALE - Re-analysis required for ${currentSource}]`;
      }

      // Invalidate and hide Phase 2 results when content or channel is modified
      if (activeLangAbortController) {
        activeLangAbortController.abort();
      }
      currentLangRequestId++;
      isLangAnalyzing = false;
      if (elements.langIntelSection) {
        elements.langIntelSection.style.display = "none";
      }

      // Invalidate and hide Phase 3 Smart Reporter when content or channel is modified
      if (elements.smartReporterSection) {
        elements.smartReporterSection.style.display = "none";
      }
      resetSmartReporterState();
    } else {
      if (elements.outputResults) {
        elements.outputResults.classList.remove("is-stale");
      }
      if (elements.staleNotice) elements.staleNotice.style.display = "none";
      if (elements.provenanceTimestamp) {
        elements.provenanceTimestamp.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      }

      // If user reverted edit back to the analyzed message, restore Phase 2 view if valid
      if (activeLangResult && elements.langIntelSection && elements.outputResults && elements.outputResults.style.display !== "none") {
        elements.langIntelSection.style.display = "block";
        if (elements.langIntelContent) elements.langIntelContent.style.display = "block";
      }

      // If user reverted edit back to the analyzed message, restore Phase 3 view if valid
      if (state.lastAnalysis && elements.smartReporterSection && elements.outputResults && elements.outputResults.style.display !== "none") {
        elements.smartReporterSection.style.display = "block";
      }
    }
  }

  // -------------------------------------------------------------------------
  // Source Selector
  // -------------------------------------------------------------------------
  function selectSource(source, triggeredBySample = false) {
    const previousSource = state.selectedSource;
    state.selectedSource = source;

    // Update active visual pill
    elements.sourcePills.forEach(pill => {
      if (pill.dataset.source === source) {
        pill.classList.add("active");
      } else {
        pill.classList.remove("active");
      }
    });

    // Update channel-specific guidance placeholder
    if (elements.messageTextarea) {
      elements.messageTextarea.placeholder = CHANNEL_PLACEHOLDERS[source] || "Paste your message content here.";
    }

    // Whenever user changes selected communication channel manually:
    if (!triggeredBySample && previousSource !== source) {
      // 1. Safely abort any in-flight analysis from the previous channel
      if (activeAbortController) {
        activeAbortController.abort();
      }
      currentRequestId++;
      if (state.isAnalyzing) {
        setLoadingState(false);
      }

      // 2. Clear previous message input completely
      if (elements.messageTextarea) {
        elements.messageTextarea.value = "";
      }

      // 3. Reset character counter to 0 / 10,000 chars
      updateCharCount();

      // 4. Clear previous analysis result, risk classification, stale warnings, and error state
      resetOutputState();
    }
  }

  elements.sourcePills.forEach(pill => {
    pill.addEventListener("click", () => {
      selectSource(pill.dataset.source, false);
    });
  });

  // -------------------------------------------------------------------------
  // Textarea Controls & Character Counter
  // -------------------------------------------------------------------------
  function updateCharCount() {
    if (!elements.messageTextarea || !elements.charCount) return;
    const count = elements.messageTextarea.value.length;
    elements.charCount.textContent = `${count.toLocaleString()} / 10,000 chars`;
    if (count > 10000) {
      elements.charCount.style.color = "var(--risk-high)";
    } else {
      elements.charCount.style.color = "var(--text-subtle)";
    }
  }

  if (elements.messageTextarea) {
    elements.messageTextarea.addEventListener("input", () => {
      updateCharCount();
      // If language intelligence request is in-flight and message modified, abort to protect against stale results
      const currentMsg = elements.messageTextarea ? elements.messageTextarea.value.trim() : "";
      if (isLangAnalyzing && currentMsg !== lastLangAnalyzedMessage) {
        if (activeLangAbortController) {
          activeLangAbortController.abort();
        }
        currentLangRequestId++;
        isLangAnalyzing = false;
        if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
        if (elements.langIntelSection) elements.langIntelSection.style.display = "none";
        updateLangStatusBadge("status-idle", "Ready");
      }
      checkStaleState();
    });
    
    // Command / Ctrl + Enter to analyze
    elements.messageTextarea.addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        e.preventDefault();
        handleAnalyze();
      }
    });
  }

  if (elements.btnClearText) {
    elements.btnClearText.addEventListener("click", () => {
      if (elements.messageTextarea) {
        elements.messageTextarea.value = "";
        updateCharCount();
        elements.messageTextarea.focus();
      }
      resetOutputState();
    });
  }

  if (elements.btnPasteSample) {
    elements.btnPasteSample.addEventListener("click", () => {
      // Load sample appropriate for currently selected channel or default to sms
      const current = (state.selectedSource || "sms").toLowerCase();
      const sampleKey = SAMPLE_MESSAGES[current] ? current : "sms";
      loadSampleIntoAnalyzer(sampleKey);
    });
  }

  // -------------------------------------------------------------------------
  // Load Sample Message into Analyzer
  // -------------------------------------------------------------------------
  function loadSampleIntoAnalyzer(sampleKey) {
    const sample = SAMPLE_MESSAGES[sampleKey];
    if (!sample) return;

    // Safely abort any in-flight analysis
    if (activeAbortController) {
      activeAbortController.abort();
    }
    currentRequestId++;
    if (state.isAnalyzing) {
      setLoadingState(false);
    }

    switchView("analyzer");
    selectSource(sample.source, true);

    if (elements.messageTextarea) {
      elements.messageTextarea.value = sample.text;
      updateCharCount();
      elements.messageTextarea.focus();
    }

    // Invalidate and reset previous results when loading a new sample
    resetOutputState();
  }

  // Bind Sample Card buttons from Overview
  document.querySelectorAll(".btn-load-sample").forEach(btn => {
    btn.addEventListener("click", (e) => {
      const sampleKey = e.currentTarget.dataset.sample;
      loadSampleIntoAnalyzer(sampleKey);
    });
  });

  // -------------------------------------------------------------------------
  // System Status Check (GET /api/status)
  // -------------------------------------------------------------------------
  let statusPollTimer = null;

  async function checkSystemStatus() {
    try {
      const response = await fetch("/api/status");
      const data = await response.json();
      state.systemStatus = data;

      if (data.configured && data.status === "ready") {
        elements.statusDot.className = "status-dot";
        elements.statusText.textContent = "ONLINE • READY";
        elements.statusModel.textContent = data.model || "gemma-4-26b-a4b-it";
      } else if (data.status === "missing_api_key") {
        elements.statusDot.className = "status-dot pending";
        elements.statusText.textContent = "KEY REQUIRED";
        elements.statusModel.textContent = "Add to .env";
      } else {
        elements.statusDot.className = "status-dot error";
        elements.statusText.textContent = "CHECK FAILED";
        elements.statusModel.textContent = data.model || "Gemma 4";
      }
    } catch (err) {
      console.warn("Could not retrieve system status:", err);
      elements.statusDot.className = "status-dot pending";
      elements.statusText.textContent = "STANDBY";
    } finally {
      // Periodically refresh inference engine health status
      if (statusPollTimer) clearTimeout(statusPollTimer);
      // Poll every 15s if failed/pending to self-heal as soon as network/upstream recovers, or 60s if ready
      const delay = (state.systemStatus?.status === "ready") ? 60000 : 15000;
      statusPollTimer = setTimeout(checkSystemStatus, delay);
    }
  }

  // -------------------------------------------------------------------------
  // AI Inference Execution (POST /api/analyze)
  // -------------------------------------------------------------------------
  async function handleAnalyze() {
    // Prevent duplicate concurrent submissions
    if (state.isAnalyzing) return;

    const message = elements.messageTextarea ? elements.messageTextarea.value.trim() : "";
    if (!message) {
      showError(
        "Message Required",
        "Please enter or paste a suspicious message into the console before analyzing.",
        "EMPTY_INPUT"
      );
      return;
    }

    if (message.length > 10000) {
      showError(
        "Message Exceeds Limit",
        "The message is too long (maximum 10,000 characters). Please shorten the text.",
        "PAYLOAD_TOO_LARGE"
      );
      return;
    }

    // Set Loading State and clear any previous stale banner
    setLoadingState(true);

    // Abort previous in-flight request if any and track current request ID
    if (activeAbortController) {
      activeAbortController.abort();
    }
    activeAbortController = new AbortController();
    const requestId = ++currentRequestId;

    // Client-side safety timeout (105 seconds) to allow backend automatic retries without indefinite loading
    const timeoutId = setTimeout(() => {
      if (requestId === currentRequestId && state.isAnalyzing) {
        activeAbortController.abort();
      }
    }, 105000);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          message: message,
          source: state.selectedSource
        }),
        signal: activeAbortController.signal
      });

      clearTimeout(timeoutId);

      // Guard against out-of-order responses
      if (requestId !== currentRequestId) return;

      const result = await response.json();

      if (!response.ok) {
        const code = result.code || `HTTP_${response.status}`;
        const title = result.error || "Analysis Failed";
        const message = result.message || "An unexpected error occurred during model inference.";
        const details = result.details || result.alternatives || null;
        showError(title, message, code, details);
        return;
      }

      if (result.status === "success" && result.analysis) {
        renderResults(result.analysis, result.model, result.source);
        if (state.systemStatus?.status !== "ready") {
          checkSystemStatus();
        }
      } else {
        showError(
          "Malformed Analysis",
          "The model responded, but the output structure could not be verified.",
          "INVALID_SCHEMA"
        );
      }

    } catch (networkErr) {
      clearTimeout(timeoutId);
      if (requestId !== currentRequestId) return;

      if (networkErr.name === "AbortError") {
        showError(
          "Inference Timeout",
          "The analysis request timed out (105s). The hosted Gemma 4 preview cluster may be experiencing high latency or congestion.",
          "CLIENT_TIMEOUT",
          "Recovery: Click 'Retry Analysis' to send the request again, or wait a few moments."
        );
      } else {
        console.error("Network error during analysis:", networkErr);
        showError(
          "Network Communication Error",
          "Could not connect to the local SHILD AI server. Verify the server is running and your network is connected.",
          "NETWORK_ERROR",
          networkErr.message
        );
      }
    } finally {
      if (requestId === currentRequestId) {
        setLoadingState(false);
        const currentInput = elements.messageTextarea ? elements.messageTextarea.value.trim() : "";
        if (currentInput === message) {
          executeLanguageIntelligence(message, state.selectedSource);
        }
      }
    }
  }

  if (elements.btnAnalyze) {
    elements.btnAnalyze.addEventListener("click", handleAnalyze);
  }

  if (elements.btnRetry) {
    elements.btnRetry.addEventListener("click", () => {
      handleAnalyze();
    });
  }

  // -------------------------------------------------------------------------
  // UI State Switchers
  // -------------------------------------------------------------------------
  let loadingInterval = null;

  function setLoadingState(isLoading) {
    state.isAnalyzing = isLoading;

    if (isLoading) {
      state.lastAnalysis = null;
      state.lastLangResult = null;
      state.lastAnalyzedMessage = "";
      state.lastAnalyzedChannel = "";
      state.smartReport = null;
      resetSmartReporterState();
      if (elements.langDiscrepancyNotice) elements.langDiscrepancyNotice.style.display = "none";

      elements.btnAnalyze.disabled = true;
      elements.btnAnalyze.innerHTML = `
        <svg class="nav-icon" style="animation: spin 1s linear infinite;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="10" stroke-opacity="0.25"></circle>
          <path d="M12 2a10 10 0 0 1 10 10" stroke-linecap="round"></path>
        </svg>
        Analyzing with Gemma 4...
      `;

      elements.outputEmpty.style.display = "none";
      elements.outputError.style.display = "none";
      elements.outputResults.style.display = "none";
      if (elements.outputResults) elements.outputResults.classList.remove("is-stale");
      if (elements.staleNotice) elements.staleNotice.style.display = "none";
      elements.outputLoading.style.display = "flex";

      // Rotate status messages for engaging cybersecurity UX
      const statusSteps = [
        "Connecting to hosted Gemma 4 (gemma-4-26b-a4b-it)...",
        "Evaluating linguistic anomalies & urgency cues...",
        "Deconstructing psychological manipulation tactics...",
        "Synthesizing structured defensive recommendations..."
      ];
      let stepIndex = 0;
      elements.loadingTextSub.textContent = statusSteps[0];
      
      loadingInterval = setInterval(() => {
        stepIndex = (stepIndex + 1) % statusSteps.length;
        elements.loadingTextSub.textContent = statusSteps[stepIndex];
      }, 1400);

    } else {
      clearInterval(loadingInterval);
      elements.btnAnalyze.disabled = false;
      elements.btnAnalyze.innerHTML = `
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon>
        </svg>
        Analyze with Gemma 4
      `;
      elements.outputLoading.style.display = "none";
    }
  }

  function showError(title, message, code, details = null) {
    elements.outputEmpty.style.display = "none";
    elements.outputLoading.style.display = "none";
    elements.outputResults.style.display = "none";
    if (elements.outputResults) elements.outputResults.classList.remove("is-stale");
    if (elements.staleNotice) elements.staleNotice.style.display = "none";
    elements.outputError.style.display = "block";

    elements.errorTitle.textContent = title;
    elements.errorMessage.textContent = message;
    elements.errorCode.textContent = code || "ERROR";

    if (details) {
      elements.errorDetails.textContent = details;
      elements.errorDetails.style.display = "block";
    } else {
      elements.errorDetails.style.display = "none";
    }
  }

  // -------------------------------------------------------------------------
  // Render Structured AI Results
  // -------------------------------------------------------------------------
  function renderResults(analysis, modelId, source) {
    hasActiveResults = true;
    lastAnalyzedMessage = elements.messageTextarea ? elements.messageTextarea.value.trim() : "";
    lastAnalyzedSource = source || state.selectedSource;

    elements.outputEmpty.style.display = "none";
    elements.outputLoading.style.display = "none";
    elements.outputError.style.display = "none";
    if (elements.outputResults) elements.outputResults.classList.remove("is-stale");
    if (elements.staleNotice) elements.staleNotice.style.display = "none";
    elements.outputResults.style.display = "block";

    // Coordinate Phase 2 Language Intelligence section display
    if (elements.langIntelSection) {
      if (isLangAnalyzing) {
        elements.langIntelSection.style.display = "block";
        if (elements.langIntelLoading) elements.langIntelLoading.style.display = "flex";
        if (elements.langIntelError) elements.langIntelError.style.display = "none";
        if (elements.langIntelContent) elements.langIntelContent.style.display = "none";
      } else if (activeLangResult) {
        elements.langIntelSection.style.display = "block";
        if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
        if (elements.langIntelError) elements.langIntelError.style.display = "none";
        if (elements.langIntelContent) elements.langIntelContent.style.display = "block";
      } else if (activeLangError) {
        elements.langIntelSection.style.display = "block";
        if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
        if (elements.langIntelError) elements.langIntelError.style.display = "block";
        if (elements.langIntelContent) elements.langIntelContent.style.display = "none";
      } else {
        elements.langIntelSection.style.display = "none";
      }
    }

    const risk = (analysis.risk_level || "Medium").toUpperCase();
    
    // Risk Configuration
    const riskConfigs = {
      HIGH: {
        bannerClass: "risk-high",
        title: "HIGH RISK DETECTED",
        desc: "Significant phishing, scam, or social engineering indicators detected.",
        badgeText: "CRITICAL THREAT",
        iconSvg: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
                    <line x1="12" y1="9" x2="12" y2="13"></line>
                    <line x1="12" y1="17" x2="12.01" y2="17"></line>
                  </svg>`
      },
      MEDIUM: {
        bannerClass: "risk-medium",
        title: "MODERATE RISK DETECTED",
        desc: "Suspicious characteristics identified. Exercise extreme caution.",
        badgeText: "SUSPICIOUS",
        iconSvg: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="10"></circle>
                    <line x1="12" y1="8" x2="12" y2="12"></line>
                    <line x1="12" y1="16" x2="12.01" y2="16"></line>
                  </svg>`
      },
      LOW: {
        bannerClass: "risk-low",
        title: "LOW RISK ASSESSED",
        desc: "No aggressive psychological manipulation or obvious scam indicators flagged. Content evaluation does not certify sender authenticity.",
        badgeText: "MINIMAL THREAT",
        iconSvg: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <path d="M9 12l2 2 4-4"></path>
                  </svg>`
      },
      UNCERTAIN: {
        bannerClass: "risk-medium",
        title: "UNCERTAIN / UNVERIFIED",
        desc: "Ambiguous signals detected without conclusive proof of fraud. Exercise caution and verify independently.",
        badgeText: "UNCERTAIN",
        iconSvg: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="10"></circle>
                    <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path>
                    <line x1="12" y1="17" x2="12.01" y2="17"></line>
                  </svg>`
      }
    };

    const cfg = riskConfigs[risk] || riskConfigs.MEDIUM;

    // Apply Banner Styling
    elements.riskBanner.className = `risk-banner ${cfg.bannerClass}`;
    elements.riskIconWrap.innerHTML = cfg.iconSvg;
    elements.riskTitle.textContent = cfg.title;
    elements.riskDesc.textContent = cfg.desc;
    elements.riskBadge.textContent = cfg.badgeText;

    // Summary
    elements.resultSummary.textContent = analysis.summary || "No summary provided.";

    // Red Flags List
    elements.redFlagsList.innerHTML = "";
    if (analysis.red_flags && analysis.red_flags.length > 0) {
      analysis.red_flags.forEach(flag => {
        const li = document.createElement("li");
        li.className = "red-flag-item";
        li.innerHTML = `
          <svg class="red-flag-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10"></circle>
            <line x1="12" y1="8" x2="12" y2="12"></line>
            <line x1="12" y1="16" x2="12.01" y2="16"></line>
          </svg>
          <span>${escapeHtml(flag)}</span>
        `;
        elements.redFlagsList.appendChild(li);
      });
    } else {
      elements.redFlagsList.innerHTML = `<li class="red-flag-item"><span>No explicit red flags flagged.</span></li>`;
    }

    // Manipulation Tactics Tags
    elements.tacticsContainer.innerHTML = "";
    if (analysis.manipulation_tactics && analysis.manipulation_tactics.length > 0) {
      analysis.manipulation_tactics.forEach(tactic => {
        const span = document.createElement("span");
        span.className = "tactic-tag";
        span.innerHTML = `
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon>
          </svg>
          ${escapeHtml(tactic)}
        `;
        elements.tacticsContainer.appendChild(span);
      });
    } else {
      elements.tacticsContainer.innerHTML = `<span class="tactic-tag">None identified</span>`;
    }

    // Recommendations Checklist
    elements.recommendationsList.innerHTML = "";
    if (analysis.recommendations && analysis.recommendations.length > 0) {
      analysis.recommendations.forEach(rec => {
        const li = document.createElement("li");
        li.className = "rec-item";
        li.innerHTML = `
          <svg class="rec-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          <span>${escapeHtml(rec)}</span>
        `;
        elements.recommendationsList.appendChild(li);
      });
    } else {
      elements.recommendationsList.innerHTML = `<li class="rec-item"><span>Maintain standard digital hygiene.</span></li>`;
    }

    // Provenance Metadata
    elements.provenanceModel.textContent = modelId || "gemma-4-26b-a4b-it";
    elements.provenanceChannel.textContent = `Channel: ${source || state.selectedSource}`;
    elements.provenanceTimestamp.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

    // Track Phase 1 analysis for cross-layer discrepancy check and Smart Reporter
    state.lastAnalysis = analysis;
    state.lastAnalyzedMessage = lastAnalyzedMessage;
    state.lastAnalyzedChannel = source || state.selectedSource;
    updateCrossLayerDiscrepancyNotice();

    // Coordinate Phase 3 Smart Incident Reporter display
    if (elements.smartReporterSection) {
      elements.smartReporterSection.style.display = "block";
    }
    if (elements.reporterPreAnalysisNotice) {
      elements.reporterPreAnalysisNotice.style.display = "none";
    }
    if (elements.reporterStatusPill) {
      elements.reporterStatusPill.className = "lang-pill-status status-idle";
      elements.reporterStatusPill.textContent = "Ready";
    }
  }

  // -------------------------------------------------------------------------
  // Language Intelligence Execution & Rendering (Phase 2)
  // -------------------------------------------------------------------------

  function resetLangIntelState() {
    if (activeLangAbortController) {
      activeLangAbortController.abort();
    }
    currentLangRequestId++;
    isLangAnalyzing = false;
    lastLangAnalyzedMessage = "";
    lastLangAnalyzedSource = "";
    activeLangResult = null;
    activeLangError = null;
    state.lastLangResult = null;

    if (elements.langIntelSection) elements.langIntelSection.style.display = "none";
    if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
    if (elements.langIntelError) elements.langIntelError.style.display = "none";
    if (elements.langIntelContent) elements.langIntelContent.style.display = "none";
    if (elements.langEntityAlert) elements.langEntityAlert.style.display = "none";
    if (elements.langDiscrepancyNotice) elements.langDiscrepancyNotice.style.display = "none";
    if (elements.langComparisonGrid) elements.langComparisonGrid.classList.remove("single-card");
    if (elements.langTranslatedCard) elements.langTranslatedCard.style.display = "";
    if (elements.langPhrasesCard) elements.langPhrasesCard.style.display = "";
    if (elements.langTranslationBanner) elements.langTranslationBanner.style.display = "none";
    if (elements.langWarningsContainer) elements.langWarningsContainer.style.display = "none";

    updateLangStatusBadge("status-idle", "Ready");
    if (elements.btnRetryLangIntel) {
      elements.btnRetryLangIntel.disabled = false;
    }
  }

  function updateCrossLayerDiscrepancyNotice() {
    const discrepancyNotice = elements.langDiscrepancyNotice || document.getElementById("lang-discrepancy-notice");
    if (!discrepancyNotice) return;

    if (!state.lastAnalysis || !state.lastLangResult) {
      discrepancyNotice.style.display = "none";
      return;
    }

    const phase1Risk = (state.lastAnalysis.risk_level || "").toLowerCase();
    const isPhase1LowOrSafe = phase1Risk === "low" || phase1Risk === "safe" || phase1Risk === "minimal";

    const phrases = Array.isArray(state.lastLangResult.suspicious_phrases) ? state.lastLangResult.suspicious_phrases : [];
    const hasCoercivePhrases = phrases.some(p => {
      const threat = ((p.threat_explanation || "") + " " + (p.original_phrase || "") + " " + (p.phrase || "")).toLowerCase();
      return (
        threat.includes("urgent") ||
        threat.includes("urgency") ||
        threat.includes("coerc") ||
        threat.includes("threat") ||
        threat.includes("extort") ||
        threat.includes("suspend") ||
        threat.includes("block") ||
        threat.includes("legal") ||
        threat.includes("arrest") ||
        threat.includes("penalt") ||
        threat.includes("deceit") ||
        threat.includes("intimidat") ||
        threat.includes("pressure")
      );
    });

    if (isPhase1LowOrSafe && phrases.length > 0 && hasCoercivePhrases) {
      discrepancyNotice.style.display = "block";
    } else {
      discrepancyNotice.style.display = "none";
    }
  }

  function setLangLoadingState(isLoading) {
    if (!elements.langIntelSection) return;

    if (isLoading) {
      elements.langIntelSection.style.display = "block";
      if (elements.langIntelLoading) elements.langIntelLoading.style.display = "flex";
      if (elements.langIntelError) elements.langIntelError.style.display = "none";
      if (elements.langIntelContent) elements.langIntelContent.style.display = "none";

      updateLangStatusBadge("status-analyzing", "Analyzing...");

      if (elements.btnRetryLangIntel) {
        elements.btnRetryLangIntel.disabled = true;
      }
    } else {
      if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
      if (elements.btnRetryLangIntel) {
        elements.btnRetryLangIntel.disabled = false;
      }
    }
  }

  function updateLangStatusBadge(statusClass, text) {
    if (!elements.langBadgeStatus) return;
    elements.langBadgeStatus.className = `lang-pill-status ${statusClass}`;
    elements.langBadgeStatus.textContent = text;
  }

  function updateConfidencePill(confidence) {
    if (!elements.langConfidencePill) return;
    const conf = (confidence || "None").trim().toLowerCase();
    let confClass = "confidence-neutral";
    let confText = confidence || "--";

    if (conf === "high") {
      confClass = "confidence-high";
    } else if (conf === "medium") {
      confClass = "confidence-medium";
    } else if (conf === "low") {
      confClass = "confidence-low";
    } else if (conf === "uncertain") {
      confClass = "confidence-uncertain";
    }

    elements.langConfidencePill.className = `lang-confidence-pill ${confClass}`;
    elements.langConfidencePill.textContent = confText.toUpperCase();
  }

  function showLanguageIntelError(title, message, code, details = null, canRetry = true) {
    if (!elements.langIntelSection) return;

    elements.langIntelSection.style.display = "block";
    if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
    if (elements.langIntelContent) elements.langIntelContent.style.display = "none";
    if (elements.langIntelError) elements.langIntelError.style.display = "block";

    updateLangStatusBadge("status-error", "Service Error");

    // Defensive string sanitization to prevent [object Object] rendering
    let cleanTitle = "Language Intelligence Unavailable";
    if (typeof title === "string" && title.trim()) {
      cleanTitle = title.trim();
    } else if (title && typeof title === "object") {
      if (typeof title.title === "string" && title.title.trim()) {
        cleanTitle = title.title.trim();
      } else if (typeof title.error === "string" && title.error.trim()) {
        cleanTitle = title.error.trim();
      }
    }

    let cleanCode = "ERROR";
    if (typeof code === "string" && code.trim()) {
      cleanCode = code.trim();
    } else if (code && typeof code === "object") {
      if (typeof code.code === "string" && code.code.trim()) {
        cleanCode = code.code.trim();
      }
    }

    let cleanMessage = "An unexpected error occurred during language analysis.";
    if (typeof message === "string" && message.trim()) {
      cleanMessage = message.trim();
    } else if (message && typeof message === "object") {
      if (typeof message.message === "string" && message.message.trim()) {
        cleanMessage = message.message.trim();
      } else if (typeof message.error === "string" && message.error.trim()) {
        cleanMessage = message.error.trim();
      }
    }

    let cleanDetails = null;
    if (typeof details === "string" && details.trim()) {
      cleanDetails = details.trim();
    } else if (details && typeof details === "object") {
      if (typeof details.details === "string" && details.details.trim()) {
        cleanDetails = details.details.trim();
      } else if (typeof details.message === "string" && details.message.trim()) {
        cleanDetails = details.message.trim();
      }
    }

    if (elements.langErrorTitle) {
      elements.langErrorTitle.textContent = cleanTitle;
    }
    if (elements.langErrorCode) {
      elements.langErrorCode.textContent = cleanCode;
    }
    if (elements.langErrorMessage) {
      elements.langErrorMessage.textContent = cleanMessage;
    }

    if (elements.langErrorDetails) {
      if (cleanDetails) {
        elements.langErrorDetails.textContent = cleanDetails;
        elements.langErrorDetails.style.display = "block";
      } else {
        elements.langErrorDetails.textContent = "";
        elements.langErrorDetails.style.display = "none";
      }
    }

    if (elements.btnRetryLangIntel) {
      elements.btnRetryLangIntel.style.display = canRetry ? "inline-flex" : "none";
      elements.btnRetryLangIntel.disabled = !canRetry;
    }
  }

  function renderOriginalMessageWithHighlights(container, originalText, suspiciousPhrases) {
    if (!container) return;
    container.innerHTML = "";
    if (!originalText) return;

    if (!Array.isArray(suspiciousPhrases) || suspiciousPhrases.length === 0) {
      container.textContent = originalText;
      return;
    }

    // Extract unique, non-empty candidate phrases
    const phraseCandidates = suspiciousPhrases
      .map(sp => (sp && typeof sp.original_phrase === "string" ? sp.original_phrase.trim() : ""))
      .filter(p => p.length > 0);

    if (phraseCandidates.length === 0) {
      container.textContent = originalText;
      return;
    }

    const uniquePhrases = Array.from(new Set(phraseCandidates));

    // Find all exact occurrences in originalText (exact match first, case-insensitive exact fallback)
    const intervals = [];
    const textLower = originalText.toLowerCase();

    uniquePhrases.forEach(phrase => {
      // Case-insensitive exact substring matching covers both exact-case and mixed/upper/lower occurrences
      const phraseLower = phrase.toLowerCase();
      let posLower = textLower.indexOf(phraseLower);
      while (posLower !== -1) {
        intervals.push({ start: posLower, end: posLower + phrase.length });
        posLower = textLower.indexOf(phraseLower, posLower + phraseLower.length);
      }
    });

    if (intervals.length === 0) {
      container.textContent = originalText;
      return;
    }

    // Sort intervals by start ascending, then length descending
    intervals.sort((a, b) => {
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    // Filter non-overlapping intervals
    const nonOverlapping = [];
    let lastEnd = 0;
    for (const interval of intervals) {
      if (interval.start >= lastEnd) {
        nonOverlapping.push(interval);
        lastEnd = interval.end;
      }
    }

    // Construct pure DOM nodes (safe against XSS, preserves whitespace, links non-executable)
    let currentIndex = 0;
    for (const interval of nonOverlapping) {
      if (interval.start > currentIndex) {
        container.appendChild(document.createTextNode(originalText.slice(currentIndex, interval.start)));
      }
      const mark = document.createElement("mark");
      mark.style.background = "rgba(239, 68, 68, 0.22)";
      mark.style.color = "#fca5a5";
      mark.style.borderBottom = "2px solid var(--risk-high)";
      mark.style.borderRadius = "2px";
      mark.style.padding = "0 3px";
      mark.textContent = originalText.slice(interval.start, interval.end);
      container.appendChild(mark);
      currentIndex = interval.end;
    }

    if (currentIndex < originalText.length) {
      container.appendChild(document.createTextNode(originalText.slice(currentIndex)));
    }
  }

  function renderLanguageIntel(result) {
    if (!elements.langIntelSection) return;

    elements.langIntelSection.style.display = "block";
    if (elements.langIntelLoading) elements.langIntelLoading.style.display = "none";
    if (elements.langIntelError) elements.langIntelError.style.display = "none";
    if (elements.langIntelContent) elements.langIntelContent.style.display = "block";

    const detectedLang = result.detected_language || "Unknown / unsupported";
    const langCode = result.language_code || null;
    const confidence = result.confidence || "None";
    const isEnglish = result.is_english === true || detectedLang === "English";
    const status = result.status || "success";

    // 1. Meta Bar: Detected Language Name & Code
    if (elements.langDetectedName) {
      elements.langDetectedName.textContent = detectedLang;
    }
    if (elements.langDetectedCode) {
      if (langCode) {
        elements.langDetectedCode.textContent = langCode;
        elements.langDetectedCode.style.display = "inline-block";
      } else {
        elements.langDetectedCode.textContent = "--";
        elements.langDetectedCode.style.display = "none";
      }
    }

    // 2. Meta Bar: Confidence Pill
    updateConfidencePill(confidence);

    // 3. Meta Bar: Entity Status Pill & Entity Alert
    const entityVal = result.entity_validation;
    if (isEnglish) {
      // Native English: translation and entity cross-checking are not applicable
      if (elements.langEntityStatusPill) {
        elements.langEntityStatusPill.className = "lang-entity-pill entity-neutral";
        elements.langEntityStatusPill.textContent = "NOT APPLICABLE (NATIVE ENGLISH)";
      }
      if (elements.langEntityAlert) {
        elements.langEntityAlert.style.display = "none";
      }
    } else if (!entityVal || entityVal.all_preserved === null || entityVal.all_preserved === undefined) {
      // Missing, null, or un-evaluated -> MUST display NOT EVALUATED (Never VERIFIED by default)
      if (elements.langEntityStatusPill) {
        elements.langEntityStatusPill.className = "lang-entity-pill entity-neutral";
        elements.langEntityStatusPill.textContent = "NOT EVALUATED";
      }
      if (elements.langEntityAlert) {
        elements.langEntityAlert.style.display = "none";
      }
    } else if (entityVal.all_preserved === false) {
      if (elements.langEntityStatusPill) {
        elements.langEntityStatusPill.className = "lang-entity-pill entity-warning";
        elements.langEntityStatusPill.textContent = "WARNING / MISMATCH";
      }
      if (elements.langEntityAlert) {
        elements.langEntityAlert.style.display = "block";
      }
      if (elements.langEntityMismatchesList) {
        elements.langEntityMismatchesList.innerHTML = "";
        const mismatched = Array.isArray(entityVal.entities)
          ? entityVal.entities.filter(e => e.status !== "preserved")
          : [];
        if (mismatched.length > 0) {
          mismatched.forEach(ent => {
            const item = document.createElement("div");
            item.className = "lang-mismatch-item";

            const typeSpan = document.createElement("span");
            typeSpan.className = "mismatch-type";
            typeSpan.textContent = `[${(ent.entity_type || "ENTITY").toUpperCase()}] ${ent.status || "MISMATCH"}:`;

            const valSpan = document.createElement("span");
            valSpan.className = "mismatch-val";
            let valText = `Original: "${ent.original_value || ""}"`;
            if (ent.warning) {
              valText += ` — ${ent.warning}`;
            } else if (ent.status === "omitted") {
              valText += " (omitted in translation)";
            } else if (ent.status === "modified") {
              valText += ent.translated_value ? ` -> Translated: "${ent.translated_value}"` : " (altered in translation)";
            }
            valSpan.textContent = valText;

            item.appendChild(typeSpan);
            item.appendChild(valSpan);
            elements.langEntityMismatchesList.appendChild(item);
          });
        } else if (Array.isArray(entityVal.warnings) && entityVal.warnings.length > 0) {
          entityVal.warnings.forEach(warn => {
            const item = document.createElement("div");
            item.className = "lang-mismatch-item";

            const typeSpan = document.createElement("span");
            typeSpan.className = "mismatch-type";
            typeSpan.textContent = "[INTEGRITY NOTICE]:";

            const valSpan = document.createElement("span");
            valSpan.className = "mismatch-val";
            valSpan.textContent = warn;

            item.appendChild(typeSpan);
            item.appendChild(valSpan);
            elements.langEntityMismatchesList.appendChild(item);
          });
        }
      }
    } else if (entityVal.all_preserved === true) {
      if (elements.langEntityStatusPill) {
        elements.langEntityStatusPill.className = "lang-entity-pill entity-verified";
        elements.langEntityStatusPill.textContent = "VERIFIED";
      }
      if (elements.langEntityAlert) {
        elements.langEntityAlert.style.display = "none";
      }
    } else {
      // Fallback for any unexpected entity state (Never VERIFIED by default)
      if (elements.langEntityStatusPill) {
        elements.langEntityStatusPill.className = "lang-entity-pill entity-neutral";
        elements.langEntityStatusPill.textContent = "NOT EVALUATED";
      }
      if (elements.langEntityAlert) {
        elements.langEntityAlert.style.display = "none";
      }
    }

    // 4. Header Status Badge
    if (isEnglish) {
      updateLangStatusBadge("status-native", "Native English");
    } else if (status === "uncertain_detection" || confidence.toLowerCase() === "uncertain") {
      updateLangStatusBadge("status-uncertain", "Uncertain");
    } else if (status === "unsupported_language") {
      updateLangStatusBadge("status-unsupported", "Unsupported");
    } else if (status === "translation_failed") {
      updateLangStatusBadge("status-error", "Translation Failed");
    } else if (status === "success") {
      if (entityVal && entityVal.all_preserved === false) {
        updateLangStatusBadge("status-uncertain", "Entity Warning");
      } else {
        updateLangStatusBadge("status-success", "Translated");
      }
    } else {
      updateLangStatusBadge("status-idle", escapeHtml(status));
    }

    // 5. Dual-Text Comparison vs Native English Single Card
    const originalText = result.original_message || (elements.messageTextarea ? elements.messageTextarea.value.trim() : "");
    const comparisonGrid = elements.langComparisonGrid || document.getElementById("lang-comparison-grid");

    if (isEnglish) {
      // Native English: render single clean evidence card without duplicate translation card
      if (comparisonGrid) {
        comparisonGrid.classList.add("single-card");
      }
      if (elements.langTranslatedCard) {
        elements.langTranslatedCard.style.display = "none";
      }
      if (elements.langOriginalCardTitle) {
        elements.langOriginalCardTitle.textContent = "Native English Evidence";
      }
      if (elements.langOriginalChannel) {
        const channelLabel = (result.channel || state.selectedSource || "RAW").toUpperCase();
        elements.langOriginalChannel.textContent = `${channelLabel} EVIDENCE`;
      }
      const isRtlOriginal = Boolean(
        result.is_rtl ||
        result.text_direction === "rtl" ||
        /[\u0590-\u05FF\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]/.test(originalText)
      );
      if (elements.langOriginalText) {
        elements.langOriginalText.dir = isRtlOriginal ? "rtl" : "ltr";
        elements.langOriginalText.classList.toggle("rtl-text", isRtlOriginal);
      }
      if (elements.langTranslatedText) {
        elements.langTranslatedText.dir = "ltr";
        elements.langTranslatedText.classList.remove("rtl-text");
      }
      renderOriginalMessageWithHighlights(
        elements.langOriginalText,
        originalText,
        result.suspicious_phrases
      );
    } else {
      // Multilingual: restore dual-card comparison grid
      if (comparisonGrid) {
        comparisonGrid.classList.remove("single-card");
      }
      if (elements.langTranslatedCard) {
        elements.langTranslatedCard.style.display = "";
      }
      if (elements.langOriginalCardTitle) {
        elements.langOriginalCardTitle.textContent = "Original Message Evidence";
      }
      if (elements.langOriginalChannel) {
        const channelLabel = (result.channel || state.selectedSource || "RAW").toUpperCase();
        elements.langOriginalChannel.textContent = `${channelLabel} EVIDENCE`;
      }
      const isRtlOriginal = Boolean(
        result.is_rtl ||
        result.text_direction === "rtl" ||
        /[\u0590-\u05FF\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]/.test(originalText)
      );
      if (elements.langOriginalText) {
        elements.langOriginalText.dir = isRtlOriginal ? "rtl" : "ltr";
        elements.langOriginalText.classList.toggle("rtl-text", isRtlOriginal);
      }
      if (elements.langTranslatedText) {
        elements.langTranslatedText.dir = "ltr";
        elements.langTranslatedText.classList.remove("rtl-text");
      }
      renderOriginalMessageWithHighlights(
        elements.langOriginalText,
        originalText,
        result.suspicious_phrases
      );

      // 6. Dual-Text Comparison: English Translation Card
      if (elements.langTranslationBanner && elements.langTranslatedText && elements.langTranslationTypeBadge) {
        if (status === "uncertain_detection" || confidence.toLowerCase() === "uncertain") {
          elements.langTranslationTypeBadge.textContent = "UNCERTAIN";
          elements.langTranslationBanner.className = "lang-translation-banner banner-uncertain";
          elements.langTranslationBanner.innerHTML = `
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0;">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
              <line x1="12" y1="9" x2="12" y2="13"></line>
              <line x1="12" y1="17" x2="12.01" y2="17"></line>
            </svg>
            <span>Language identification is uncertain due to limited context. Translation was not generated to avoid fabricating evidence.</span>
          `;
          elements.langTranslationBanner.style.display = "flex";
          elements.langTranslatedText.textContent = "Language identification is uncertain. To preserve forensic reliability, no translation was generated. Inspect original text on the left.";
        } else if (status === "unsupported_language" || detectedLang === "Unknown / unsupported") {
          elements.langTranslationTypeBadge.textContent = "UNSUPPORTED";
          elements.langTranslationBanner.className = "lang-translation-banner banner-unsupported";
          elements.langTranslationBanner.innerHTML = `
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0;">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
            <span>Translation is unavailable for ${escapeHtml(detectedLang)}. Rely strictly on the raw original evidence on the left.</span>
          `;
          elements.langTranslationBanner.style.display = "flex";
          elements.langTranslatedText.textContent = "Automated translation is unavailable because the source language could not be reliably identified or translated. Rely strictly on the raw original evidence on the left.";
        } else if (status === "translation_failed" || !result.translated_text) {
          elements.langTranslationTypeBadge.textContent = "TRANSLATION FAILED";
          elements.langTranslationBanner.className = "lang-translation-banner banner-uncertain";
          elements.langTranslationBanner.innerHTML = `
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0;">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
            <span>Translation could not be completed for this message. Raw original message is preserved on the left.</span>
          `;
          elements.langTranslationBanner.style.display = "flex";
          elements.langTranslatedText.textContent = "Translation could not be completed by the model. Raw evidence is preserved on the left.";
        } else {
          // Translation successful
          elements.langTranslationTypeBadge.textContent = "ENGLISH TRANSLATION";
          elements.langTranslationBanner.style.display = "none";
          elements.langTranslatedText.textContent = result.translated_text;
        }
      }
    }

    // 7. Suspicious Phrases Section
    const phrases = Array.isArray(result.suspicious_phrases) ? result.suspicious_phrases : [];
    if (isEnglish && phrases.length === 0) {
      // Do not display an unnecessary empty Suspicious Multilingual Phrases panel for native English messages
      if (elements.langPhrasesCard) {
        elements.langPhrasesCard.style.display = "none";
      }
    } else {
      if (elements.langPhrasesCard) {
        elements.langPhrasesCard.style.display = "";
      }
      if (elements.langPhrasesCount) {
        elements.langPhrasesCount.textContent = `${phrases.length} Detected`;
      }
      if (elements.langPhrasesList && elements.langPhrasesEmpty) {
        elements.langPhrasesList.innerHTML = "";
        if (phrases.length > 0) {
          elements.langPhrasesEmpty.style.display = "none";
          phrases.forEach(phrase => {
            const item = document.createElement("div");
            item.className = "lang-phrase-item";

            const origRow = document.createElement("div");
            origRow.className = "lang-phrase-original-row";
            const origTag = document.createElement("span");
            origTag.className = "lang-phrase-tag";
            origTag.textContent = "Original Phrase:";
            origRow.appendChild(origTag);
            const origTextSpan = document.createElement("span");
            origTextSpan.className = "lang-phrase-original-text";
            if (/[\u0590-\u05FF\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]/.test(phrase.original_phrase || "")) {
              origTextSpan.dir = "rtl";
              origTextSpan.classList.add("rtl-text");
            }
            origTextSpan.textContent = phrase.original_phrase || "--";
            origRow.appendChild(origTextSpan);
            item.appendChild(origRow);

            // Omit redundant duplicate English Meaning row for native English messages
            if (!isEnglish) {
              const engRow = document.createElement("div");
              engRow.className = "lang-phrase-english-row";
              const engTag = document.createElement("span");
              engTag.className = "lang-phrase-tag";
              engTag.textContent = "English Meaning:";
              engRow.appendChild(engTag);
              const engTextSpan = document.createElement("span");
              engTextSpan.textContent = phrase.english_meaning || "--";
              engRow.appendChild(engTextSpan);
              item.appendChild(engRow);
            }

            const threatRow = document.createElement("div");
            threatRow.className = "lang-phrase-threat-row";
            const threatTag = document.createElement("span");
            threatTag.className = "lang-phrase-tag";
            threatTag.textContent = "Threat Context:";
            threatRow.appendChild(threatTag);
            const threatTextSpan = document.createElement("span");
            threatTextSpan.textContent = phrase.threat_explanation || "--";
            threatRow.appendChild(threatTextSpan);
            item.appendChild(threatRow);

            elements.langPhrasesList.appendChild(item);
          });
        } else {
          elements.langPhrasesEmpty.style.display = "flex";
        }
      }
    }

    // 8. Analysis Discrepancy Check (Phase 1 vs Phase 2)
    state.lastLangResult = result;
    updateCrossLayerDiscrepancyNotice();

    // 9. Warnings Section
    const warnings = Array.isArray(result.warnings) ? result.warnings : [];
    if (elements.langWarningsContainer && elements.langWarningsList) {
      elements.langWarningsList.innerHTML = "";
      if (warnings.length > 0) {
        elements.langWarningsContainer.style.display = "block";
        warnings.forEach(warn => {
          const li = document.createElement("li");
          li.textContent = warn;
          elements.langWarningsList.appendChild(li);
        });
      } else {
        elements.langWarningsContainer.style.display = "none";
      }
    }
  }

  async function executeLanguageIntelligence(message, channel) {
    // Prevent duplicate concurrent requests
    if (isLangAnalyzing) return;
    if (!message || !message.trim()) return;

    isLangAnalyzing = true;
    lastLangAnalyzedMessage = message.trim();
    lastLangAnalyzedSource = channel;
    activeLangResult = null;
    activeLangError = null;

    // Abort previous in-flight Phase 2 request if any
    if (activeLangAbortController) {
      activeLangAbortController.abort();
    }
    activeLangAbortController = new AbortController();
    const langRequestId = ++currentLangRequestId;

    // Show loading state in Language Intelligence section
    setLangLoadingState(true);

    // Client-side safety timeout (105 seconds)
    let timedOut = false;
    const timeoutId = setTimeout(() => {
      if (langRequestId === currentLangRequestId && isLangAnalyzing) {
        timedOut = true;
        activeLangAbortController.abort();
      }
    }, 105000);

    try {
      const response = await fetch("/api/language-intel", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          message: message.trim(),
          channel: channel
        }),
        signal: activeLangAbortController.signal
      });

      clearTimeout(timeoutId);

      // Guard against out-of-order responses
      if (langRequestId !== currentLangRequestId) return;

      let result = null;
      try {
        result = await response.json();
      } catch (parseErr) {
        // Non-JSON response (e.g. HTML gateway 502/504 error)
        result = null;
      }

      if (!response.ok) {
        const errObj = (result && typeof result.error === "object" && result.error !== null)
          ? result.error
          : null;

        let code = "HTTP_" + response.status;
        if (errObj && typeof errObj.code === "string" && errObj.code.trim()) {
          code = errObj.code.trim();
        } else if (result && typeof result.code === "string" && result.code.trim()) {
          code = result.code.trim();
        }

        let title = "";
        if (result && typeof result.title === "string" && result.title.trim()) {
          title = result.title.trim();
        } else if (result && typeof result.error === "string" && result.error.trim()) {
          title = result.error.trim();
        } else if (errObj && typeof errObj.title === "string" && errObj.title.trim()) {
          title = errObj.title.trim();
        } else {
          if (response.status === 400) {
            title = "Invalid Request";
          } else if (response.status === 401 || response.status === 403) {
            title = "Authentication Error";
          } else if (response.status === 404) {
            title = "Model Not Found";
          } else if (response.status === 422) {
            title = "Unprocessable Entity";
          } else if (response.status === 429) {
            title = "Rate Limit Exceeded";
          } else if (response.status === 502) {
            title = "Bad Gateway";
          } else if (response.status === 503) {
            title = "Language Service Unavailable";
          } else if (response.status === 504) {
            title = "Language Analysis Timeout";
          } else {
            title = "Language Intelligence Unavailable";
          }
        }

        let msg = "An unexpected error occurred during language analysis.";
        if (errObj && typeof errObj.message === "string" && errObj.message.trim()) {
          msg = errObj.message.trim();
        } else if (result && typeof result.message === "string" && result.message.trim()) {
          msg = result.message.trim();
        } else if (result && typeof result.detail === "string" && result.detail.trim()) {
          msg = result.detail.trim();
        } else if (response.status === 503) {
          msg = "The language intelligence service is temporarily unavailable or overloaded. Please try again shortly.";
        } else if (response.status === 504) {
          msg = "The language intelligence request timed out waiting for the model upstream.";
        } else if (response.status >= 500) {
          msg = "A server error occurred while processing the language intelligence request.";
        }

        let details = null;
        if (errObj && typeof errObj.details === "string" && errObj.details.trim()) {
          details = errObj.details.trim();
        } else if (result && typeof result.details === "string" && result.details.trim()) {
          details = result.details.trim();
        }

        const canRetry = response.status !== 400 && response.status !== 422;
        activeLangError = { title, message: msg, code, details };
        showLanguageIntelError(title, msg, code, details, canRetry);
        return;
      }

      if (result && result.status) {
        if (result.status === "error") {
          const errInfo = (result && typeof result.error === "object" && result.error !== null)
            ? result.error
            : {};
          const title = "Language Intelligence Unavailable";
          const msg = (typeof errInfo.message === "string" && errInfo.message.trim())
            || (typeof result.message === "string" && result.message.trim())
            || (typeof result.error === "string" && result.error.trim())
            || "The language intelligence service encountered an error.";
          const code = (typeof errInfo.code === "string" && errInfo.code.trim())
            || (typeof result.code === "string" && result.code.trim())
            || "SERVICE_ERROR";
          const details = (typeof errInfo.details === "string" && errInfo.details.trim())
            || (typeof result.details === "string" && result.details.trim())
            || null;
          activeLangError = { title, message: msg, code, details };
          showLanguageIntelError(title, msg, code, details, true);
        } else {
          activeLangResult = result;
          renderLanguageIntel(result);
        }
      } else {
        activeLangError = {
          title: "Malformed Response",
          message: "The language intelligence service returned an unexpected response structure.",
          code: "INVALID_SCHEMA",
          details: null
        };
        showLanguageIntelError(
          activeLangError.title,
          activeLangError.message,
          activeLangError.code,
          null,
          true
        );
      }

    } catch (networkErr) {
      clearTimeout(timeoutId);
      if (langRequestId !== currentLangRequestId) return;

      if (networkErr.name === "AbortError") {
        if (timedOut) {
          activeLangError = {
            title: "Language Analysis Timeout",
            message: "The language intelligence request timed out (105s). The hosted Gemma 4 preview cluster may be experiencing high latency or congestion.",
            code: "CLIENT_TIMEOUT",
            details: "Recovery: Click 'Retry Language Analysis' to send the request again, or wait a few moments."
          };
          showLanguageIntelError(
            activeLangError.title,
            activeLangError.message,
            activeLangError.code,
            activeLangError.details,
            true
          );
        }
        // If aborted not by timeout, do nothing (user changed channel, modified input, cleared, or started new analysis)
      } else {
        console.error("Network error during language intelligence:", networkErr);
        activeLangError = {
          title: "Network Communication Error",
          message: "Could not connect to the local SHILD AI server for language intelligence. Verify your connection.",
          code: "NETWORK_ERROR",
          details: networkErr.message
        };
        showLanguageIntelError(
          activeLangError.title,
          activeLangError.message,
          activeLangError.code,
          activeLangError.details,
          true
        );
      }
    } finally {
      if (langRequestId === currentLangRequestId) {
        isLangAnalyzing = false;
        if (elements.langIntelLoading) {
          elements.langIntelLoading.style.display = "none";
        }
      }
    }
  }

  // Bind Language Intelligence Retry Button
  if (elements.btnRetryLangIntel) {
    elements.btnRetryLangIntel.addEventListener("click", () => {
      if (isLangAnalyzing) return;
      const currentMsg = elements.messageTextarea ? elements.messageTextarea.value.trim() : "";
      const currentSource = state.selectedSource;

      // Stale guard: Retry is only permitted for the active unedited submission
      if (!currentMsg || currentMsg !== lastLangAnalyzedMessage || currentSource !== lastLangAnalyzedSource) {
        showLanguageIntelError(
          "Stale Analysis",
          "Message content or communication channel has been modified. Please click 'Analyze with Gemma 4' to perform a complete re-analysis.",
          "STALE_INPUT",
          null,
          false
        );
        return;
      }

      executeLanguageIntelligence(lastLangAnalyzedMessage, lastLangAnalyzedSource);
    });
  }

  // =========================================================================
  // Phase 3: Smart Incident Reporter & Evidence Dossier
  // =========================================================================

  let isReportCompiling = false;
  let isPdfGenerating = false;

  function resetSmartReporterState() {
    state.smartReport = null;
    isReportCompiling = false;
    isPdfGenerating = false;

    if (elements.smartReporterSection) {
      elements.smartReporterSection.style.display = "none";
    }
    if (elements.smartReporterConfigCard) {
      elements.smartReporterConfigCard.style.display = "none";
    }
    if (elements.smartReporterPreview) {
      elements.smartReporterPreview.style.display = "none";
    }
    if (elements.smartReporterError) {
      elements.smartReporterError.style.display = "none";
      elements.smartReporterError.textContent = "";
    }
    if (elements.smartReporterLoading) {
      elements.smartReporterLoading.style.display = "none";
    }
    if (elements.reporterDossierContent) {
      elements.reporterDossierContent.innerHTML = "";
    }
    if (elements.btnToggleReporterText) {
      elements.btnToggleReporterText.textContent = "Prepare Scam Report Dossier";
    }
    if (elements.reporterStatusPill) {
      elements.reporterStatusPill.className = "lang-pill-status status-idle";
      elements.reporterStatusPill.textContent = "Ready";
    }
    if (elements.reporterRegionSelect) {
      elements.reporterRegionSelect.value = "IN";
    }
    if (elements.reporterLossSelect) {
      elements.reporterLossSelect.value = "";
    }
    if (elements.reporterDatetimeInput) {
      elements.reporterDatetimeInput.value = "";
    }
    if (elements.reporterNotesInput) {
      elements.reporterNotesInput.value = "";
    }
    if (elements.reporterPreAnalysisNotice) {
      elements.reporterPreAnalysisNotice.style.display = "none";
    }
  }

  function handleSmartReporterNav() {
    if (hasActiveResults && state.lastAnalysis) {
      if (state.currentView !== "analyzer") {
        switchView("analyzer");
      }
      if (elements.reporterPreAnalysisNotice) {
        elements.reporterPreAnalysisNotice.style.display = "none";
      }
      if (elements.smartReporterSection) {
        elements.smartReporterSection.style.display = "block";
      }
      if (elements.smartReporterConfigCard) {
        elements.smartReporterConfigCard.style.display = "block";
        if (elements.btnToggleReporterText) {
          elements.btnToggleReporterText.textContent = "Collapse Configuration";
        }
      }
      setTimeout(() => {
        if (elements.smartReporterSection) {
          elements.smartReporterSection.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }, 50);
    } else {
      switchView("analyzer");
      if (elements.reporterPreAnalysisNotice) {
        elements.reporterPreAnalysisNotice.style.display = "flex";
      }
      if (elements.messageTextarea) {
        elements.messageTextarea.focus();
      }
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }

  function handleToggleReporterPanel() {
    if (!elements.smartReporterConfigCard) return;
    const isHidden = elements.smartReporterConfigCard.style.display === "none";
    elements.smartReporterConfigCard.style.display = isHidden ? "block" : "none";
    if (elements.btnToggleReporterText) {
      elements.btnToggleReporterText.textContent = isHidden ? "Collapse Configuration" : "Prepare Scam Report Dossier";
    }
    if (isHidden && !state.smartReport) {
      handleGenerateSmartReport();
    }
  }

  function buildSmartReportPayload() {
    const rawMsg = state.lastAnalyzedMessage || (elements.messageTextarea ? elements.messageTextarea.value.trim() : "");
    const channel = state.lastAnalyzedChannel || state.selectedSource || "Other";
    const region = (elements.reporterRegionSelect && elements.reporterRegionSelect.value) ? elements.reporterRegionSelect.value : "IN";
    let loss = elements.reporterLossSelect ? elements.reporterLossSelect.value : "";
    if (loss === "Not specified" || loss === "none") {
      loss = "";
    }
    const dt = elements.reporterDatetimeInput ? elements.reporterDatetimeInput.value.trim() : "";
    const notes = elements.reporterNotesInput ? elements.reporterNotesInput.value.trim() : "";

    return {
      original_message: rawMsg,
      channel: channel,
      region: region,
      analysis: state.lastAnalysis,
      language_intel: state.lastLangResult,
      user_context: {
        financial_loss_reported: loss,
        incident_datetime: dt,
        additional_notes: notes
      }
    };
  }

  async function handleGenerateSmartReport() {
    if (isReportCompiling) return;
    if (!state.lastAnalysis) {
      showReporterError("Please perform a forensic analysis of a message before preparing an evidence report.");
      return;
    }

    isReportCompiling = true;
    if (elements.smartReporterError) elements.smartReporterError.style.display = "none";
    if (elements.smartReporterLoading) elements.smartReporterLoading.style.display = "flex";
    if (elements.btnGenerateReport) elements.btnGenerateReport.disabled = true;
    if (elements.reporterStatusPill) {
      elements.reporterStatusPill.className = "lang-pill-status status-loading";
      elements.reporterStatusPill.textContent = "Compiling";
    }

    const payload = buildSmartReportPayload();

    let response;
    try {
      response = await fetch("/api/smart-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
    } catch (networkErr) {
      console.error("Network communication failure contacting /api/smart-report:", networkErr);
      showReporterError("Network communication failure. Could not connect to the local SHILD AI server. Verify the server is running on port 5000.");
      if (elements.reporterStatusPill) {
        elements.reporterStatusPill.className = "lang-pill-status status-error";
        elements.reporterStatusPill.textContent = "Network Error";
      }
      isReportCompiling = false;
      if (elements.smartReporterLoading) elements.smartReporterLoading.style.display = "none";
      if (elements.btnGenerateReport) elements.btnGenerateReport.disabled = false;
      return;
    }

    // Safely parse JSON or text response
    let data = null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        data = await response.json();
      } catch (parseErr) {
        console.warn("Failed to parse JSON response body:", parseErr);
      }
    } else {
      try {
        const textBody = await response.text();
        console.warn("Received non-JSON response from /api/smart-report:", textBody);
      } catch (_) {}
    }

    if (!response.ok) {
      let errMsg = "Failed to compile smart report.";
      if (data && (data.message || data.error)) {
        errMsg = data.message || data.error;
      } else if (response.status === 404) {
        errMsg = "Endpoint Not Found (HTTP 404): The /api/smart-report route is missing. The server process may need to be restarted to load Phase 3 routes.";
      } else if (response.status === 500) {
        errMsg = "Server Error (HTTP 500): The server encountered an internal error while compiling the evidence report.";
      } else {
        errMsg = `Server returned HTTP ${response.status} (${response.statusText || "Error"}).`;
      }

      showReporterError(errMsg);
      if (elements.reporterStatusPill) {
        elements.reporterStatusPill.className = "lang-pill-status status-error";
        elements.reporterStatusPill.textContent = `HTTP ${response.status}`;
      }
      isReportCompiling = false;
      if (elements.smartReporterLoading) elements.smartReporterLoading.style.display = "none";
      if (elements.btnGenerateReport) elements.btnGenerateReport.disabled = false;
      return;
    }

    if (!data || !data.report) {
      showReporterError("Unexpected response structure: server did not return a valid 'report' object.");
      if (elements.reporterStatusPill) {
        elements.reporterStatusPill.className = "lang-pill-status status-error";
        elements.reporterStatusPill.textContent = "Invalid Response";
      }
      isReportCompiling = false;
      if (elements.smartReporterLoading) elements.smartReporterLoading.style.display = "none";
      if (elements.btnGenerateReport) elements.btnGenerateReport.disabled = false;
      return;
    }

    try {
      state.smartReport = data.report;
      renderSmartReportPreview(data.report);
      if (elements.smartReporterPreview) {
        elements.smartReporterPreview.style.display = "block";
      }
      if (elements.reporterStatusPill) {
        elements.reporterStatusPill.className = "lang-pill-status status-ready";
        elements.reporterStatusPill.textContent = "Dossier Ready";
      }
    } catch (renderErr) {
      console.error("DOM rendering error in renderSmartReportPreview:", renderErr);
      showReporterError(`Preview Rendering Error: ${renderErr.message || "Failed to render dossier preview."}`);
      if (elements.reporterStatusPill) {
        elements.reporterStatusPill.className = "lang-pill-status status-error";
        elements.reporterStatusPill.textContent = "Render Error";
      }
    } finally {
      isReportCompiling = false;
      if (elements.smartReporterLoading) elements.smartReporterLoading.style.display = "none";
      if (elements.btnGenerateReport) elements.btnGenerateReport.disabled = false;
    }
  }

  function showReporterError(msg) {
    if (!elements.smartReporterError) return;
    elements.smartReporterError.textContent = msg;
    elements.smartReporterError.style.display = "block";
  }

  async function handleDownloadPdf() {
    if (isPdfGenerating) return;
    if (!state.lastAnalysis) {
      showReporterError("Cannot export PDF without verified forensic analysis.");
      return;
    }

    isPdfGenerating = true;
    const btn = elements.btnDownloadPdf;
    const label = elements.btnDownloadPdfText;
    if (btn) btn.disabled = true;
    if (label) label.textContent = "Generating PDF...";
    if (elements.smartReporterError) elements.smartReporterError.style.display = "none";

    const payload = buildSmartReportPayload();

    let response;
    try {
      response = await fetch("/api/smart-report/pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
    } catch (networkErr) {
      console.error("Network communication failure contacting /api/smart-report/pdf:", networkErr);
      showReporterError("Network communication failure while downloading PDF dossier. Verify the local server is running on port 5000.");
      isPdfGenerating = false;
      if (btn) btn.disabled = false;
      if (label) label.textContent = "Download Forensic PDF";
      return;
    }

    if (!response.ok) {
      let errMsg = "Failed to generate PDF dossier.";
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        try {
          const errJson = await response.json();
          errMsg = errJson.message || errJson.error || errMsg;
        } catch (_) {}
      } else if (response.status === 404) {
        errMsg = "Endpoint Not Found (HTTP 404): The /api/smart-report/pdf route is missing. The server process may need to be restarted to load Phase 3 routes.";
      } else if (response.status === 500) {
        errMsg = "Server Error (HTTP 500): The server encountered an error while generating the PDF dossier.";
      } else {
        errMsg = `Server returned HTTP ${response.status} (${response.statusText || "Error"}) during PDF export.`;
      }

      showReporterError(errMsg);
      isPdfGenerating = false;
      if (btn) btn.disabled = false;
      if (label) label.textContent = "Download Forensic PDF";
      return;
    }

    try {
      const blob = await response.blob();
      const blobUrl = window.URL.createObjectURL(blob);
      const tempLink = document.createElement("a");
      tempLink.href = blobUrl;
      tempLink.download = "shild-ai-scam-report.pdf";
      document.body.appendChild(tempLink);
      tempLink.click();
      document.body.removeChild(tempLink);
      setTimeout(() => window.URL.revokeObjectURL(blobUrl), 1000);
    } catch (blobErr) {
      console.error("Blob URL processing error:", blobErr);
      showReporterError("Failed to process downloaded PDF data.");
    } finally {
      isPdfGenerating = false;
      if (btn) btn.disabled = false;
      if (label) label.textContent = "Download Forensic PDF";
    }
  }

  function handleCopyReport() {
    if (!state.smartReport) {
      showReporterError("Please generate the report dossier before copying.");
      return;
    }
    const plainText = compilePlainReportText(state.smartReport);
    if (!plainText) return;

    const label = elements.btnCopyReportText;
    const showCopiedFeedback = () => {
      if (label) label.textContent = "✓ Copied!";
      setTimeout(() => {
        if (label) label.textContent = "Copy Text Report";
      }, 2500);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(plainText)
        .then(showCopiedFeedback)
        .catch(() => fallbackCopy(plainText, showCopiedFeedback));
    } else {
      fallbackCopy(plainText, showCopiedFeedback);
    }
  }

  function fallbackCopy(text, callback) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try {
      document.execCommand("copy");
      if (callback) callback();
    } catch (err) {
      console.warn("Clipboard copy failed:", err);
      showReporterError("Could not copy report text to clipboard.");
    }
    document.body.removeChild(ta);
  }

  function compilePlainReportText(report) {
    if (!report) return "";
    const ev = report.original_evidence || {};
    const ind = report.extracted_indicators || {};
    const ai = report.ai_assessment || {};
    const uc = report.user_context || {};
    const guidance = Array.isArray(report.reporting_guidance) ? report.reporting_guidance : [];

    let out = "========================================================\n";
    out += "  SHILD AI — INCIDENT EVIDENCE DOSSIER\n";
    out += "========================================================\n\n";
    out += (report.submission_disclaimer || "") + "\n\n";

    out += "1. ORIGINAL EVIDENCE & CRYPTOGRAPHIC VERIFICATION:\n";
    out += "--------------------------------------------------------\n";
    out += `SHA-256 Fingerprint: ${ev.sha256_fingerprint || "--"}\n`;
    out += `Channel:             ${ev.channel || "--"}\n`;
    out += `Captured At (UTC):   ${ev.captured_at_utc || "--"}\n\n`;
    out += "Verbatim Message Content (Strictly Unmodified):\n";
    out += `\"\"\"\n${ev.original_message || ""}\n\"\"\"\n\n`;

    out += "2. EXTRACTED THREAT INDICATORS (DEFANGED):\n";
    out += "--------------------------------------------------------\n";
    const addCat = (title, items) => {
      out += `${title}:\n`;
      if (Array.isArray(items) && items.length > 0) {
        items.forEach(itm => { out += `  • ${itm}\n`; });
      } else {
        out += "  • None detected\n";
      }
    };
    addCat("Defanged URLs", ind.urls);
    addCat("Phone Numbers", ind.phone_numbers);
    addCat("Email Addresses", ind.email_addresses);
    addCat("Monetary Amounts", ind.monetary_amounts);
    addCat("Verification Codes/OTPs", ind.otps_and_codes);
    addCat("Transaction IDs", ind.transaction_ids);
    out += "\n";

    out += "3. AI FORENSIC ASSESSMENT (GOOGLE GEMMA 4):\n";
    out += "--------------------------------------------------------\n";
    out += `Assessed Threat Level: ${ai.risk_level || "Uncertain"}\n`;
    out += `Executive Summary:     ${ai.summary || "None"}\n`;
    if (Array.isArray(ai.red_flags) && ai.red_flags.length > 0) {
      out += "Red Flags:\n";
      ai.red_flags.forEach(rf => { out += `  • ${rf}\n`; });
    }
    if (Array.isArray(ai.manipulation_tactics) && ai.manipulation_tactics.length > 0) {
      out += "Manipulation Tactics:\n";
      ai.manipulation_tactics.forEach(t => { out += `  • ${t}\n`; });
    }
    if (Array.isArray(ai.recommended_actions) && ai.recommended_actions.length > 0) {
      out += "Recommended Actions:\n";
      ai.recommended_actions.forEach(a => { out += `  [ ] ${a}\n`; });
    }
    if (ai.language_intel_available) {
      out += `Language Intelligence: ${ai.detected_language || "Multilingual"}\n`;
      if (ai.english_translation) {
        out += `Faithful Translation:  ${ai.english_translation}\n`;
      }
    }
    out += `Classification Note:   ${ai.classification_note || ""}\n\n`;

    out += "4. VOLUNTARY USER CONTEXT:\n";
    out += "--------------------------------------------------------\n";
    out += `Source Note:             ${uc.source_note || ""}\n`;
    out += `Financial Loss Reported: ${uc.financial_loss_reported || "Not specified"}\n`;
    out += `Incident Date/Time:      ${uc.incident_datetime || "Not specified"}\n`;
    out += `Additional User Notes:   ${uc.additional_notes || "None provided."}\n\n`;

    out += `5. VERIFIED REPORTING GUIDANCE (REGION: ${report.region || "IN"}):\n`;
    out += "--------------------------------------------------------\n";
    guidance.forEach(g => {
      out += `• ${g.authority || "Official Authority"}\n`;
      if (g.portal_url) out += `  Portal:   ${g.portal_url}\n`;
      if (g.helpline) out += `  Helpline: ${g.helpline}\n`;
      if (g.recommended_for) out += `  Purpose:  ${g.recommended_for}\n`;
      if (g.action_steps) out += `  Action:   ${g.action_steps}\n`;
      out += "\n";
    });

    out += "========================================================\n";
    out += "  SHILD AI — Think Before You Trust.\n";
    out += "========================================================\n";
    return out;
  }

  function renderSmartReportPreview(report) {
    if (!elements.reporterDossierContent) return;
    const container = elements.reporterDossierContent;
    container.innerHTML = "";

    // 1. SECTION 1: ORIGINAL EVIDENCE & CRYPTOGRAPHIC VERIFICATION
    const ev = report.original_evidence || {};
    const card1 = document.createElement("div");
    card1.className = "reporter-card";

    const header1 = document.createElement("div");
    header1.className = "reporter-card-header";
    const title1 = document.createElement("h5");
    title1.className = "reporter-card-title";
    title1.textContent = "1. Original Evidence & Cryptographic Verification";
    header1.appendChild(title1);
    card1.appendChild(header1);

    const body1 = document.createElement("div");
    body1.className = "reporter-card-body";

    const metaRow = document.createElement("div");
    metaRow.className = "reporter-meta-row";

    const shaItem = document.createElement("div");
    const shaLabel = document.createElement("span");
    shaLabel.textContent = "SHA-256: ";
    const shaTag = document.createElement("code");
    shaTag.className = "reporter-mono-tag";
    shaTag.textContent = ev.sha256_fingerprint || "--";
    shaItem.appendChild(shaLabel);
    shaItem.appendChild(shaTag);
    metaRow.appendChild(shaItem);

    const chItem = document.createElement("div");
    const chLabel = document.createElement("span");
    chLabel.textContent = "Channel: ";
    const chVal = document.createElement("span");
    chVal.className = "reporter-meta-val";
    chVal.textContent = ev.channel || "--";
    chItem.appendChild(chLabel);
    chItem.appendChild(chVal);
    metaRow.appendChild(chItem);

    const capItem = document.createElement("div");
    const capLabel = document.createElement("span");
    capLabel.textContent = "Captured (UTC): ";
    const capVal = document.createElement("span");
    capVal.className = "reporter-meta-val";
    capVal.textContent = ev.captured_at_utc || "--";
    capItem.appendChild(capLabel);
    capItem.appendChild(capVal);
    metaRow.appendChild(capItem);

    body1.appendChild(metaRow);

    const rawLabel = document.createElement("div");
    rawLabel.style.fontSize = "0.8rem";
    rawLabel.style.color = "var(--text-muted)";
    rawLabel.style.marginBottom = "6px";
    rawLabel.textContent = "Verbatim Input Message (Strictly Unmodified):";
    body1.appendChild(rawLabel);

    const rawBox = document.createElement("div");
    rawBox.className = "reporter-raw-box";
    rawBox.textContent = ev.original_message || "";
    body1.appendChild(rawBox);

    card1.appendChild(body1);
    container.appendChild(card1);

    // 2. SECTION 2: EXTRACTED THREAT INDICATORS
    const ind = report.extracted_indicators || {};
    const card2 = document.createElement("div");
    card2.className = "reporter-card";

    const header2 = document.createElement("div");
    header2.className = "reporter-card-header";
    const title2 = document.createElement("h5");
    title2.className = "reporter-card-title";
    title2.textContent = "2. Extracted Threat Indicators (Defanged)";
    header2.appendChild(title2);
    card2.appendChild(header2);

    const body2 = document.createElement("div");
    body2.className = "reporter-card-body";

    const indGrid = document.createElement("div");
    indGrid.className = "reporter-indicators-grid";

    const categories = [
      { key: "urls", label: "Defanged Web Addresses (URLs)" },
      { key: "phone_numbers", label: "Phone Numbers & Shortcodes" },
      { key: "email_addresses", label: "Email Addresses" },
      { key: "monetary_amounts", label: "Monetary Amounts" },
      { key: "otps_and_codes", label: "Verification Codes / OTPs" },
      { key: "transaction_ids", label: "Transaction Reference IDs" }
    ];

    categories.forEach(cat => {
      const group = document.createElement("div");
      group.className = "reporter-indicator-group";

      const label = document.createElement("div");
      label.className = "reporter-indicator-label";
      label.textContent = cat.label;
      group.appendChild(label);

      const items = Array.isArray(ind[cat.key]) ? ind[cat.key] : [];
      if (items.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "reporter-indicator-list";
        items.forEach(itm => {
          const li = document.createElement("li");
          li.className = "reporter-indicator-item";
          li.textContent = itm;
          ul.appendChild(li);
        });
        group.appendChild(ul);
      } else {
        const emptySpan = document.createElement("span");
        emptySpan.className = "reporter-indicator-empty";
        emptySpan.textContent = "None detected";
        group.appendChild(emptySpan);
      }
      indGrid.appendChild(group);
    });

    body2.appendChild(indGrid);
    card2.appendChild(body2);
    container.appendChild(card2);

    // 3. SECTION 3: AI FORENSIC ASSESSMENT
    const ai = report.ai_assessment || {};
    const card3 = document.createElement("div");
    card3.className = "reporter-card";

    const header3 = document.createElement("div");
    header3.className = "reporter-card-header";
    const title3 = document.createElement("h5");
    title3.className = "reporter-card-title";
    title3.textContent = "3. AI Forensic Assessment (Gemma 4)";
    header3.appendChild(title3);
    card3.appendChild(header3);

    const body3 = document.createElement("div");
    body3.className = "reporter-card-body";

    const riskRow = document.createElement("div");
    riskRow.style.marginBottom = "10px";
    const riskPill = document.createElement("span");
    const riskLvl = (ai.risk_level || "Uncertain");
    let pillClass = "status-warning";
    if (riskLvl.toLowerCase().includes("high")) pillClass = "status-danger";
    else if (riskLvl.toLowerCase().includes("low")) pillClass = "status-success";
    riskPill.className = "lang-pill-status " + pillClass;
    riskPill.textContent = "Assessed Threat: " + riskLvl;
    riskRow.appendChild(riskPill);
    body3.appendChild(riskRow);

    if (ai.summary) {
      const sumHeader = document.createElement("strong");
      sumHeader.style.display = "block";
      sumHeader.style.fontSize = "0.84rem";
      sumHeader.style.color = "var(--text-secondary)";
      sumHeader.style.marginBottom = "4px";
      sumHeader.textContent = "Threat Executive Summary:";
      body3.appendChild(sumHeader);

      const sumP = document.createElement("p");
      sumP.style.fontSize = "0.85rem";
      sumP.style.color = "var(--text-primary)";
      sumP.style.marginBottom = "10px";
      sumP.textContent = ai.summary;
      body3.appendChild(sumP);
    }

    const redFlags = Array.isArray(ai.red_flags) ? ai.red_flags : [];
    if (redFlags.length > 0) {
      const rfTitle = document.createElement("strong");
      rfTitle.style.display = "block";
      rfTitle.style.fontSize = "0.84rem";
      rfTitle.style.color = "var(--risk-high)";
      rfTitle.style.marginBottom = "4px";
      rfTitle.textContent = "Suspicious Phrases & Red Flags:";
      body3.appendChild(rfTitle);

      const rfUl = document.createElement("ul");
      rfUl.style.margin = "0 0 10px 18px";
      rfUl.style.fontSize = "0.82rem";
      rfUl.style.color = "var(--text-secondary)";
      redFlags.forEach(rf => {
        const li = document.createElement("li");
        li.textContent = rf;
        rfUl.appendChild(li);
      });
      body3.appendChild(rfUl);
    }

    const tactics = Array.isArray(ai.manipulation_tactics) ? ai.manipulation_tactics : [];
    if (tactics.length > 0) {
      const tctTitle = document.createElement("strong");
      tctTitle.style.display = "block";
      tctTitle.style.fontSize = "0.84rem";
      tctTitle.style.color = "var(--violet)";
      tctTitle.style.marginBottom = "4px";
      tctTitle.textContent = "Manipulation Tactics Detected:";
      body3.appendChild(tctTitle);

      const tctUl = document.createElement("ul");
      tctUl.style.margin = "0 0 10px 18px";
      tctUl.style.fontSize = "0.82rem";
      tctUl.style.color = "var(--text-secondary)";
      tactics.forEach(t => {
        const li = document.createElement("li");
        li.textContent = t;
        tctUl.appendChild(li);
      });
      body3.appendChild(tctUl);
    }

    const actions = Array.isArray(ai.recommended_actions) ? ai.recommended_actions : [];
    if (actions.length > 0) {
      const actTitle = document.createElement("strong");
      actTitle.style.display = "block";
      actTitle.style.fontSize = "0.84rem";
      actTitle.style.color = "var(--cyan)";
      actTitle.style.marginBottom = "4px";
      actTitle.textContent = "Recommended Defensive Actions:";
      body3.appendChild(actTitle);

      const actUl = document.createElement("ul");
      actUl.style.margin = "0 0 10px 18px";
      actUl.style.fontSize = "0.82rem";
      actUl.style.color = "var(--text-secondary)";
      actions.forEach(a => {
        const li = document.createElement("li");
        li.textContent = a;
        actUl.appendChild(li);
      });
      body3.appendChild(actUl);
    }

    if (ai.language_intel_available) {
      const langBox = document.createElement("div");
      langBox.style.padding = "8px 12px";
      langBox.style.background = "rgba(61, 225, 232, 0.05)";
      langBox.style.borderRadius = "var(--radius-sm)";
      langBox.style.border = "1px solid rgba(61, 225, 232, 0.2)";
      langBox.style.marginBottom = "10px";

      const langTitle = document.createElement("strong");
      langTitle.style.display = "block";
      langTitle.style.fontSize = "0.82rem";
      langTitle.style.color = "var(--cyan)";
      langTitle.textContent = "Language Intelligence: " + (ai.detected_language || "Multilingual");
      langBox.appendChild(langTitle);

      if (ai.english_translation) {
        const transP = document.createElement("p");
        transP.style.fontSize = "0.82rem";
        transP.style.color = "var(--text-secondary)";
        transP.style.marginTop = "4px";
        transP.textContent = "Translation: " + ai.english_translation;
        langBox.appendChild(transP);
      }
      body3.appendChild(langBox);
    }

    const classNote = document.createElement("div");
    classNote.style.fontSize = "0.76rem";
    classNote.style.color = "var(--text-subtle)";
    classNote.style.fontStyle = "italic";
    classNote.textContent = ai.classification_note || "";
    body3.appendChild(classNote);

    card3.appendChild(body3);
    container.appendChild(card3);

    // 4. SECTION 4: VOLUNTARY USER CONTEXT
    const uc = report.user_context || {};
    const card4 = document.createElement("div");
    card4.className = "reporter-card";

    const header4 = document.createElement("div");
    header4.className = "reporter-card-header";
    const title4 = document.createElement("h5");
    title4.className = "reporter-card-title";
    title4.textContent = "4. Voluntary User Context (Unverified)";
    header4.appendChild(title4);
    card4.appendChild(header4);

    const body4 = document.createElement("div");
    body4.className = "reporter-card-body";

    const sourceNote = document.createElement("div");
    sourceNote.style.fontSize = "0.76rem";
    sourceNote.style.color = "var(--text-subtle)";
    sourceNote.style.fontStyle = "italic";
    sourceNote.style.marginBottom = "8px";
    sourceNote.textContent = uc.source_note || "";
    body4.appendChild(sourceNote);

    const lossRow = document.createElement("div");
    lossRow.style.fontSize = "0.82rem";
    lossRow.style.marginBottom = "4px";
    const lossLabel = document.createElement("strong");
    lossLabel.textContent = "Financial Loss Reported: ";
    const lossVal = document.createElement("span");
    lossVal.textContent = uc.financial_loss_reported || "Not specified";
    lossRow.appendChild(lossLabel);
    lossRow.appendChild(lossVal);
    body4.appendChild(lossRow);

    const dtRow = document.createElement("div");
    dtRow.style.fontSize = "0.82rem";
    dtRow.style.marginBottom = "6px";
    const dtLabel = document.createElement("strong");
    dtLabel.textContent = "Incident Date / Time: ";
    const dtVal = document.createElement("span");
    dtVal.textContent = uc.incident_datetime || "Not specified";
    dtRow.appendChild(dtLabel);
    dtRow.appendChild(dtVal);
    body4.appendChild(dtRow);

    const notesLabel = document.createElement("strong");
    notesLabel.style.display = "block";
    notesLabel.style.fontSize = "0.82rem";
    notesLabel.style.color = "var(--text-secondary)";
    notesLabel.textContent = "Additional User Notes:";
    body4.appendChild(notesLabel);

    const notesBox = document.createElement("div");
    notesBox.className = "reporter-raw-box";
    notesBox.style.marginTop = "4px";
    notesBox.textContent = uc.additional_notes || "None provided.";
    body4.appendChild(notesBox);

    card4.appendChild(body4);
    container.appendChild(card4);

    // 5. SECTION 5: VERIFIED REPORTING GUIDANCE
    const guidance = Array.isArray(report.reporting_guidance) ? report.reporting_guidance : [];
    const card5 = document.createElement("div");
    card5.className = "reporter-card";

    const header5 = document.createElement("div");
    header5.className = "reporter-card-header";
    const title5 = document.createElement("h5");
    title5.className = "reporter-card-title";
    title5.textContent = `5. Verified Reporting Guidance (${report.region || "IN"})`;
    header5.appendChild(title5);
    card5.appendChild(header5);

    const body5 = document.createElement("div");
    body5.className = "reporter-card-body";

    guidance.forEach(g => {
      const gCard = document.createElement("div");
      gCard.className = "reporter-guidance-card";

      const gTop = document.createElement("div");
      gTop.className = "reporter-guidance-top";

      const gName = document.createElement("span");
      gName.className = "reporter-guidance-name";
      gName.textContent = g.authority || "Authority";
      gTop.appendChild(gName);

      if (g.helpline) {
        const gHlp = document.createElement("span");
        gHlp.className = "reporter-guidance-helpline";
        gHlp.textContent = "Helpline: " + g.helpline;
        gTop.appendChild(gHlp);
      }
      gCard.appendChild(gTop);

      if (g.portal_url) {
        const gUrl = document.createElement("div");
        gUrl.className = "reporter-guidance-url";
        const a = document.createElement("a");
        a.href = g.portal_url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = g.portal_url;
        gUrl.appendChild(a);
        gCard.appendChild(gUrl);
      }

      if (g.recommended_for) {
        const gRec = document.createElement("div");
        gRec.style.fontSize = "0.8rem";
        gRec.style.color = "var(--text-secondary)";
        gRec.style.marginBottom = "4px";
        const gRecLabel = document.createElement("strong");
        gRecLabel.textContent = "Recommended for: ";
        gRec.appendChild(gRecLabel);
        const gRecSpan = document.createElement("span");
        gRecSpan.textContent = g.recommended_for;
        gRec.appendChild(gRecSpan);
        gCard.appendChild(gRec);
      }

      if (g.action_steps) {
        const gSteps = document.createElement("div");
        gSteps.className = "reporter-guidance-steps";
        gSteps.textContent = g.action_steps;
        gCard.appendChild(gSteps);
      }

      body5.appendChild(gCard);
    });

    card5.appendChild(body5);
    container.appendChild(card5);
  }

  // Bind Smart Reporter Events
  if (elements.btnToggleReporterPanel) {
    elements.btnToggleReporterPanel.addEventListener("click", handleToggleReporterPanel);
  }
  if (elements.btnGenerateReport) {
    elements.btnGenerateReport.addEventListener("click", handleGenerateSmartReport);
  }
  if (elements.btnDownloadPdf) {
    elements.btnDownloadPdf.addEventListener("click", handleDownloadPdf);
  }
  if (elements.btnPrintReport) {
    elements.btnPrintReport.addEventListener("click", () => {
      window.print();
    });
  }
  if (elements.btnCopyReport) {
    elements.btnCopyReport.addEventListener("click", handleCopyReport);
  }
  if (elements.reporterRegionSelect) {
    elements.reporterRegionSelect.addEventListener("change", () => {
      if (state.smartReport) {
        handleGenerateSmartReport();
      }
    });
  }

  // -------------------------------------------------------------------------
  // Phase 4: Scam Simulation Lab (100% Isolated Client-Side Training State)
  // -------------------------------------------------------------------------
  const simulationState = {
    difficulty: "beginner",
    category: "all",
    scenarios: [],
    currentIndex: 0,
    selectedVerdict: "",
    selectedClueIds: [],
    attempts: [],
    isRetryMode: false,
    hasSubmittedCurrent: false,
    isActive: false
  };

  function getSimEngine() {
    return window.SHILD_SIMULATION_SCENARIOS || null;
  }

  function formatVerdictLabel(verdict) {
    if (verdict === "legitimate") return "Legitimate";
    if (verdict === "suspicious") return "Suspicious";
    if (verdict === "scam") return "Scam";
    return "Unknown";
  }

  function formatDifficultyLabel(diff) {
    if (!diff) return "Beginner";
    return diff.charAt(0).toUpperCase() + diff.slice(1);
  }

  function clearSimNode(el) {
    if (!el) return;
    el.textContent = "";
  }

  function startSimulationSession(customScenarios = null, retryMode = false) {
    const engine = getSimEngine();
    if (!engine) return;

    const diff = elements.simDifficultySelect ? elements.simDifficultySelect.value : "beginner";
    const cat = elements.simCategorySelect ? elements.simCategorySelect.value : "all";

    const chosen = Array.isArray(customScenarios) && customScenarios.length > 0
      ? customScenarios.slice()
      : engine.selectSessionScenarios(diff, cat);

    if (!chosen || chosen.length === 0) return;

    simulationState.difficulty = diff;
    simulationState.category = cat;
    simulationState.scenarios = chosen;
    simulationState.currentIndex = 0;
    simulationState.selectedVerdict = "";
    simulationState.selectedClueIds = [];
    simulationState.attempts = [];
    simulationState.isRetryMode = Boolean(retryMode);
    simulationState.hasSubmittedCurrent = false;
    simulationState.isActive = true;

    if (elements.simIntroCard) elements.simIntroCard.style.display = "none";
    if (elements.simSummaryCard) elements.simSummaryCard.style.display = "none";
    if (elements.simWorkspace) elements.simWorkspace.style.display = "block";
    if (elements.simModeBadge) {
      elements.simModeBadge.style.display = simulationState.isRetryMode ? "inline-block" : "none";
    }

    renderCurrentSimulationScenario();
  }

  function updateVerdictSelectionUI(verdict) {
    simulationState.selectedVerdict = verdict;
    if (elements.simVerdictButtons) {
      elements.simVerdictButtons.forEach(btn => {
        const isMatch = btn.dataset.verdict === verdict;
        if (isMatch) {
          btn.classList.add("selected");
          btn.setAttribute("aria-pressed", "true");
        } else {
          btn.classList.remove("selected");
          btn.setAttribute("aria-pressed", "false");
        }
      });
    }
    if (elements.simValidationError) {
      elements.simValidationError.style.display = "none";
      elements.simValidationError.textContent = "";
    }
  }

  function renderCurrentSimulationScenario() {
    const scenario = simulationState.scenarios[simulationState.currentIndex];
    if (!scenario) return;

    const total = simulationState.scenarios.length;
    const currentNum = simulationState.currentIndex + 1;
    const runningPts = simulationState.attempts.reduce((sum, a) => sum + (a.totalScore || 0), 0);

    simulationState.selectedVerdict = "";
    simulationState.selectedClueIds = [];
    simulationState.hasSubmittedCurrent = false;
    updateVerdictSelectionUI("");

    if (elements.simProgressText) {
      elements.simProgressText.textContent = `Scenario ${currentNum} of ${total}`;
    }
    if (elements.simScenarioMeta) {
      elements.simScenarioMeta.textContent =
        `${formatDifficultyLabel(scenario.difficulty)} • ${scenario.categoryLabel}`;
    }
    if (elements.simRunningScore) {
      elements.simRunningScore.textContent = `Score: ${runningPts} pts`;
    }
    if (elements.simProgressBarFill) {
      const pct = total > 0 ? Math.round(((currentNum - 1) / total) * 100) : 0;
      elements.simProgressBarFill.style.width = `${pct}%`;
    }

    // Populate Channel Device Card safely via textContent
    if (elements.simCardChannel) elements.simCardChannel.textContent = scenario.channel || "SMS";
    if (elements.simCardTimestamp) elements.simCardTimestamp.textContent = scenario.timestamp || "";
    if (elements.simCardSender) elements.simCardSender.textContent = scenario.sender || "Unknown";
    if (elements.simCardMessage) elements.simCardMessage.textContent = scenario.message || "";

    // Render Clue Checkboxes safely via createElement + textContent
    if (elements.simCluesList) {
      clearSimNode(elements.simCluesList);
      const clues = Array.isArray(scenario.clues) ? scenario.clues : [];
      clues.forEach(clue => {
        const label = document.createElement("label");
        label.className = "sim-clue-label";

        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.className = "sim-clue-checkbox";
        checkbox.value = clue.id;
        checkbox.addEventListener("change", () => {
          if (checkbox.checked) {
            if (!simulationState.selectedClueIds.includes(clue.id)) {
              simulationState.selectedClueIds.push(clue.id);
            }
          } else {
            simulationState.selectedClueIds = simulationState.selectedClueIds.filter(id => id !== clue.id);
          }
        });

        const textSpan = document.createElement("span");
        textSpan.textContent = clue.text;

        label.appendChild(checkbox);
        label.appendChild(textSpan);
        elements.simCluesList.appendChild(label);
      });
    }

    if (elements.simAssessmentCard) elements.simAssessmentCard.style.display = "block";
    if (elements.simRevealCard) elements.simRevealCard.style.display = "none";
    if (elements.simValidationError) {
      elements.simValidationError.style.display = "none";
      elements.simValidationError.textContent = "";
    }
  }

  function handleSimulationSubmit() {
    if (simulationState.hasSubmittedCurrent) return;
    const engine = getSimEngine();
    const scenario = simulationState.scenarios[simulationState.currentIndex];
    if (!engine || !scenario) return;

    if (!simulationState.selectedVerdict) {
      if (elements.simValidationError) {
        elements.simValidationError.textContent =
          "Please select a classification (Legitimate, Suspicious, or Scam) before submitting.";
        elements.simValidationError.style.display = "block";
      }
      return;
    }

    const result = engine.evaluateSimulationAttempt(
      scenario,
      simulationState.selectedVerdict,
      simulationState.selectedClueIds
    );
    simulationState.attempts.push(result);
    simulationState.hasSubmittedCurrent = true;

    const totalPts = simulationState.attempts.reduce((sum, a) => sum + (a.totalScore || 0), 0);
    if (elements.simRunningScore) {
      elements.simRunningScore.textContent = `Score: ${totalPts} pts`;
    }
    if (elements.simProgressBarFill) {
      const pct = Math.round(((simulationState.currentIndex + 1) / simulationState.scenarios.length) * 100);
      elements.simProgressBarFill.style.width = `${pct}%`;
    }

    renderSimulationReveal(result);
  }

  function renderSimulationReveal(result) {
    if (elements.simAssessmentCard) elements.simAssessmentCard.style.display = "none";
    if (elements.simRevealCard) elements.simRevealCard.style.display = "block";

    if (elements.simRevealBanner) {
      elements.simRevealBanner.className = "sim-reveal-banner";
      if (result.isExactVerdict) {
        elements.simRevealBanner.classList.add("sim-banner-exact");
      } else if (result.isPartialVerdict) {
        elements.simRevealBanner.classList.add("sim-banner-partial");
      } else {
        elements.simRevealBanner.classList.add("sim-banner-miss");
      }
    }

    if (elements.simRevealStatusTitle) {
      if (result.isExactVerdict) {
        elements.simRevealStatusTitle.textContent = "Exact Classification Match";
      } else if (result.isPartialVerdict) {
        elements.simRevealStatusTitle.textContent = "Partial Credit (Adjacent Risk Tier)";
      } else {
        elements.simRevealStatusTitle.textContent = "Classification Mismatch";
      }
    }

    if (elements.simRevealVerdictCompare) {
      elements.simRevealVerdictCompare.textContent =
        `Your Verdict: ${formatVerdictLabel(result.userVerdict)} | Correct Verdict: ${formatVerdictLabel(result.correctVerdict)}`;
    }

    if (elements.simRevealPoints) {
      elements.simRevealPoints.textContent = `${result.totalScore} / ${result.maxScore}`;
    }
    if (elements.simRevealBreakdown) {
      elements.simRevealBreakdown.textContent =
        `Verdict: ${result.verdictScore}/60 + Clues: ${result.clueScore}/40`;
    }

    const exp = result.explanation || {};
    if (elements.simRevealSummary) {
      elements.simRevealSummary.textContent = exp.summary || "";
    }

    if (elements.simRevealClues) {
      clearSimNode(elements.simRevealClues);
      (result.clueBreakdown || []).forEach(item => {
        const row = document.createElement("div");
        row.className = "sim-reveal-clue-item";
        if (item.isCorrect && item.wasSelected) {
          row.classList.add("clue-good");
        } else if (!item.isCorrect && item.wasSelected) {
          row.classList.add("clue-bad");
        }

        const txt = document.createElement("span");
        const prefix = item.isCorrect ? "[Valid Indicator] " : "[Distractor] ";
        txt.textContent = prefix + item.text;

        const delta = document.createElement("span");
        delta.className = "sim-clue-delta";
        if (item.wasSelected) {
          delta.textContent = item.pointsDelta >= 0 ? `+${item.pointsDelta} pts` : `${item.pointsDelta} pts`;
        } else {
          delta.textContent = item.isCorrect ? "Missed (+0)" : "Avoided (+0)";
        }

        row.appendChild(txt);
        row.appendChild(delta);
        elements.simRevealClues.appendChild(row);
      });
    }

    if (elements.simRevealTactics) {
      clearSimNode(elements.simRevealTactics);
      (exp.tactics || []).forEach(t => {
        const li = document.createElement("li");
        li.textContent = t;
        elements.simRevealTactics.appendChild(li);
      });
    }

    if (elements.simRevealRedflags) {
      clearSimNode(elements.simRevealRedflags);
      (exp.redFlags || []).forEach(rf => {
        const li = document.createElement("li");
        li.textContent = rf;
        elements.simRevealRedflags.appendChild(li);
      });
    }

    if (elements.simRevealSafeAction) {
      elements.simRevealSafeAction.textContent = exp.safeAction || "";
    }

    if (elements.btnSimNextText) {
      const isLast = simulationState.currentIndex + 1 >= simulationState.scenarios.length;
      elements.btnSimNextText.textContent = isLast ? "View Session Summary" : "Next Scenario";
    }
  }

  function handleSimulationNext() {
    if (simulationState.currentIndex + 1 < simulationState.scenarios.length) {
      simulationState.currentIndex++;
      renderCurrentSimulationScenario();
    } else {
      renderSimulationSummary();
    }
  }

  function renderSimulationSummary() {
    const engine = getSimEngine();
    if (!engine) return;

    const summary = engine.computeSessionSummary(simulationState.attempts);
    if (elements.simWorkspace) elements.simWorkspace.style.display = "none";
    if (elements.simSummaryCard) elements.simSummaryCard.style.display = "block";

    if (elements.simSummaryScore) {
      elements.simSummaryScore.textContent = `${summary.totalPoints} / ${summary.maxPoints}`;
    }
    if (elements.simSummaryPct) {
      elements.simSummaryPct.textContent = `${summary.percentage}%`;
    }
    if (elements.simSummaryThreatRate) {
      elements.simSummaryThreatRate.textContent =
        summary.threatCatchRate !== null ? `${summary.threatCatchRate}%` : "N/A";
    }
    if (elements.simSummaryLegitRate) {
      elements.simSummaryLegitRate.textContent =
        summary.legitimateAccuracy !== null ? `${summary.legitimateAccuracy}%` : "N/A";
    }

    if (elements.simSummaryCategories) {
      clearSimNode(elements.simSummaryCategories);
      Object.values(summary.categoryBreakdown || {}).forEach(cb => {
        const box = document.createElement("div");
        box.className = "sim-cat-stat";
        const title = document.createElement("strong");
        title.style.display = "block";
        title.textContent = cb.categoryLabel;
        const stat = document.createElement("span");
        stat.textContent = `${cb.totalPoints}/${cb.maxPoints} pts (${cb.percentage}%) • ${cb.exactMatches}/${cb.attempts} exact`;
        box.appendChild(title);
        box.appendChild(stat);
        elements.simSummaryCategories.appendChild(box);
      });
    }

    if (elements.simSummaryReviewList) {
      clearSimNode(elements.simSummaryReviewList);
      simulationState.attempts.forEach((att, idx) => {
        const row = document.createElement("div");
        row.className = "sim-review-row";

        const left = document.createElement("span");
        left.textContent =
          `#${idx + 1} [${att.categoryLabel}] Your Verdict: ${formatVerdictLabel(att.userVerdict)} | Correct: ${formatVerdictLabel(att.correctVerdict)}`;

        const right = document.createElement("strong");
        right.textContent = `${att.totalScore} / 100 pts`;

        row.appendChild(left);
        row.appendChild(right);
        elements.simSummaryReviewList.appendChild(row);
      });
    }

    if (elements.btnSimRetryMissed) {
      const missedCount = (summary.missedScenarioIds || []).length;
      elements.btnSimRetryMissed.disabled = missedCount === 0;
      const btnTextSpan = elements.btnSimRetryMissed.querySelector("span");
      if (btnTextSpan) {
        btnTextSpan.textContent = missedCount > 0
          ? `Retry Missed Scenarios (${missedCount})`
          : "No Missed Scenarios";
      }
    }
  }

  function handleRetryMissedScenarios() {
    const engine = getSimEngine();
    if (!engine) return;
    const summary = engine.computeSessionSummary(simulationState.attempts);
    const missedIds = new Set(summary.missedScenarioIds || []);
    const missedScenarios = simulationState.scenarios.filter(s => missedIds.has(s.id));
    if (missedScenarios.length > 0) {
      startSimulationSession(missedScenarios, true);
    }
  }

  // Bind Phase 4 Simulation Lab Events
  if (elements.btnSimStart) {
    elements.btnSimStart.addEventListener("click", () => startSimulationSession(null, false));
  }
  if (elements.simVerdictButtons) {
    elements.simVerdictButtons.forEach(btn => {
      btn.addEventListener("click", () => {
        if (!simulationState.hasSubmittedCurrent) {
          updateVerdictSelectionUI(btn.dataset.verdict || "");
        }
      });
    });
  }
  if (elements.btnSimSubmit) {
    elements.btnSimSubmit.addEventListener("click", handleSimulationSubmit);
  }
  if (elements.btnSimNext) {
    elements.btnSimNext.addEventListener("click", handleSimulationNext);
  }
  if (elements.btnSimRetryMissed) {
    elements.btnSimRetryMissed.addEventListener("click", handleRetryMissedScenarios);
  }
  if (elements.btnSimRestart) {
    elements.btnSimRestart.addEventListener("click", () => startSimulationSession(null, false));
  }

  // -------------------------------------------------------------------------
  // Initialize
  // -------------------------------------------------------------------------
  checkSystemStatus();
  updateCharCount();
});
