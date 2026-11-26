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
      language: "Language Intelligence (Preview)",
      reporter: "Smart Reporter (Preview)",
      simulation: "Scam Simulation Lab (Preview)"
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

    // Trigger Phase 2 language intelligence with identical message and channel context
    executeLanguageIntelligence(message, state.selectedSource);

    // Abort previous in-flight request if any and track current request ID
    if (activeAbortController) {
      activeAbortController.abort();
    }
    activeAbortController = new AbortController();
    const requestId = ++currentRequestId;

    // Client-side safety timeout (75 seconds) to prevent indefinite loading
    const timeoutId = setTimeout(() => {
      if (requestId === currentRequestId && state.isAnalyzing) {
        activeAbortController.abort();
      }
    }, 75000);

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
          "The analysis request timed out (75s). The hosted Gemma 4 preview cluster may be experiencing high latency or congestion.",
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

    // Track Phase 1 analysis for cross-layer discrepancy check
    state.lastAnalysis = analysis;
    updateCrossLayerDiscrepancyNotice();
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

      updateLangStatusBadge("status-idle", "Analyzing...");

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
            <span>Translation is currently unavailable for ${escapeHtml(detectedLang)}. SHILD AI currently supports English, Hindi, Spanish, and Hinglish.</span>
          `;
          elements.langTranslationBanner.style.display = "flex";
          elements.langTranslatedText.textContent = "Automated translation is currently unavailable for this language. Rely strictly on the raw original evidence on the left.";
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

    // Client-side safety timeout (75 seconds)
    let timedOut = false;
    const timeoutId = setTimeout(() => {
      if (langRequestId === currentLangRequestId && isLangAnalyzing) {
        timedOut = true;
        activeLangAbortController.abort();
      }
    }, 75000);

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
            message: "The language intelligence request timed out (75s). The hosted Gemma 4 preview cluster may be experiencing high latency or congestion.",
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

  // -------------------------------------------------------------------------
  // Initialize
  // -------------------------------------------------------------------------
  checkSystemStatus();
  updateCharCount();
});
