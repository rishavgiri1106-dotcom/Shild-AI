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

  function resetOutputState() {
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
  }

  function checkStaleState() {
    if (!hasActiveResults) return;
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
    } else {
      if (elements.outputResults) {
        elements.outputResults.classList.remove("is-stale");
      }
      if (elements.staleNotice) elements.staleNotice.style.display = "none";
      if (elements.provenanceTimestamp) {
        elements.provenanceTimestamp.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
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
  }

  // -------------------------------------------------------------------------
  // Initialize
  // -------------------------------------------------------------------------
  checkSystemStatus();
  updateCharCount();
});
