/**
 * SHILD AI - Phase 4 Scam Simulation Lab Scenario Bank & Scoring Engine
 * File: static/js/simulation_scenarios.js
 *
 * 100% Client-Side Curated Cybersecurity Training Data & Deterministic Evaluators.
 * Zero LLM API calls, zero external network fetches, zero persistent storage.
 *
 * Safety Guarantees:
 * - All domains use RFC 2606 reserved suffixes (.example, .test, .invalid) and are non-clickable (hxxp/hxxps).
 * - All phone numbers use fictional reserved ranges (+91-90000-014XX or +1-555-01XX).
 * - All UPI handles use @exampleupi and all organizations are strictly fictional.
 */

(function (root) {
  "use strict";

  const SIMULATION_CATEGORIES = [
    { id: "upi_payment", label: "UPI & Payment Traps" },
    { id: "phishing_links", label: "Phishing & Lookalike Domains" },
    { id: "bank_impersonation", label: "Bank & KYC Impersonation" },
    { id: "job_offers", label: "Fake Job & Task Scams" },
    { id: "delivery_scams", label: "Delivery & Customs Scams" },
    { id: "investment_crypto", label: "Investment & Guaranteed Return Scams" },
    { id: "legitimate_baseline", label: "Legitimate Everyday Communications" }
  ];

  const CATEGORY_LABEL_MAP = SIMULATION_CATEGORIES.reduce((acc, item) => {
    acc[item.id] = item.label;
    return acc;
  }, {});

  const DIFFICULTY_LEVELS = ["beginner", "intermediate", "advanced"];
  const VERDICT_TYPES = ["legitimate", "suspicious", "scam"];

  // Exact 3x3 Verdict Score Matrix (0-60 points)
  const VERDICT_SCORE_MATRIX = {
    legitimate: { legitimate: 60, suspicious: 25, scam: 0 },
    suspicious: { suspicious: 60, scam: 30, legitimate: 0 },
    scam: { scam: 60, suspicious: 25, legitimate: 0 }
  };

  /**
   * Curated Scenario Bank: 18 total scenarios
   * - 6 Beginner (2 legitimate, 2 suspicious, 2 scam)
   * - 6 Intermediate (2 legitimate, 2 suspicious, 2 scam)
   * - 6 Advanced (2 legitimate, 2 suspicious, 2 scam)
   */
  const SCENARIOS = [
    // =========================================================================
    // BEGINNER TIER (6 Scenarios: 2 legitimate, 2 suspicious, 2 scam)
    // =========================================================================
    {
      id: "sim_beg_01",
      difficulty: "beginner",
      category: "legitimate_baseline",
      categoryLabel: CATEGORY_LABEL_MAP.legitimate_baseline,
      channel: "SMS",
      sender: "NSBANK",
      timestamp: "Today, 10:14 AM",
      message:
        "NorthStar Bank: Your one-time password (OTP) for card ending 4821 at MetroMart is 649210. Valid for 5 mins. Do not share this code with anyone, including bank staff.",
      correctVerdict: "legitimate",
      clues: [
        {
          id: "c1",
          text: "Contains zero clickable hyperlinks or unverified callback phone numbers",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Explicitly warns never to share the OTP, even with bank employees",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Mentioning an OTP automatically proves the message is a phishing attack",
          isCorrect: false
        },
        {
          id: "c4",
          text: "A 5-minute OTP validity period is an artificial scam countdown",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a standard, legitimate transaction OTP. Even though it includes security trigger words like 'OTP' and '5 mins', it asks for zero callbacks, contains no links, and reinforces safety.",
        tactics: ["None — standard automated multi-factor authentication notice"],
        redFlags: ["No malicious indicators detected (legitimate transaction context expected by the user)"],
        safeAction:
          "Only enter this OTP into the MetroMart checkout screen if you personally just initiated the card transaction; never read it aloud to anyone."
      }
    },
    {
      id: "sim_beg_02",
      difficulty: "beginner",
      category: "legitimate_baseline",
      categoryLabel: CATEGORY_LABEL_MAP.legitimate_baseline,
      channel: "SMS",
      sender: "QK-DELV",
      timestamp: "Today, 11:30 AM",
      message:
        "QuickKart Order #QK90412: Your prepaid parcel is out for delivery today. Share delivery PIN 4418 only at your doorstep when receiving the package. Track inside the QuickKart app.",
      correctVerdict: "legitimate",
      clues: [
        {
          id: "c1",
          text: "Directs tracking strictly inside the official app with no embedded URL",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Specifies the delivery PIN is only for doorstep handoff of an existing prepaid order",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Any SMS mentioning a numeric PIN is always an account takeover scam",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Legitimate couriers never send delivery-day notifications via SMS",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a legitimate delivery confirmation. Genuine e-commerce delivery PINs verify physical parcel handoff at your door and do not ask for payments or links.",
        tactics: ["None — routine logistics notification"],
        redFlags: ["No external payment link or fee demand present"],
        safeAction:
          "Confirm your order #QK90412 inside the QuickKart app and provide the 4-digit PIN only to the courier physically handing you the parcel."
      }
    },
    {
      id: "sim_beg_03",
      difficulty: "beginner",
      category: "bank_impersonation",
      categoryLabel: CATEGORY_LABEL_MAP.bank_impersonation,
      channel: "WhatsApp",
      sender: "+1-555-0142",
      timestamp: "Today, 01:05 PM",
      message:
        "Hello, this is NorthStar Bank Support Desk. We noticed an unusual login from a new device. Reply YES to confirm if it was you, or reply HELP to connect with our agent.",
      correctVerdict: "suspicious",
      clues: [
        {
          id: "c1",
          text: "Arrives on WhatsApp from a generic mobile number (+1-555-0142) without verified account details",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Vague 'unusual login' claim attempts to open a live chat before showing official app evidence",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Because no clickable link is included, replying cannot pose any social engineering risk",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Banks normally verify suspicious logins via unverified personal WhatsApp numbers",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This outreach is suspicious and unverified. Scammers frequently initiate 'Reply YES/HELP' conversations from regular numbers to warm up victims before extracting OTPs or remote-access installs.",
        tactics: [
          "Conversational pretexting ('Reply HELP')",
          "Unverified support desk impersonation",
          "Fear of unauthorized account access"
        ],
        redFlags: [
          "Sent from an ordinary mobile number (+1-555-0142)",
          "No specific card tail digits, timestamp, or verified business identity"
        ],
        safeAction:
          "Do not reply on WhatsApp. Open your official NorthStar Bank app directly or call the helpline printed on the back of your card."
      }
    },
    {
      id: "sim_beg_04",
      difficulty: "beginner",
      category: "delivery_scams",
      categoryLabel: CATEGORY_LABEL_MAP.delivery_scams,
      channel: "Email",
      sender: "dispatch-notice@bluepeak-mail.example",
      timestamp: "Today, 02:22 PM",
      message:
        "Delivery Notice: Attempt #1 for parcel BP-7721 failed due to an incomplete street unit. Please reply to this email with your preferred redelivery date and confirm your contact phone number.",
      correctVerdict: "suspicious",
      clues: [
        {
          id: "c1",
          text: "Asks you to reply with your phone number for an unexpected parcel without sender verification",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Uses a generic dispatch domain (.example) instead of a verifiable retailer order page",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Since no money is requested yet, sharing your phone number carries zero risk",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Every real parcel delivery failure can only be resolved by replying to random emails",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This email is suspicious. While it does not yet demand payment or link to a credential page, replying confirms an active inbox and exposes your phone number for follow-up smishing attacks.",
        tactics: [
          "Information harvesting (confirming active email + phone)",
          "Logistics inconvenience pretext"
        ],
        redFlags: [
          "No merchant name or verifiable item description",
          "Unverified dispatch domain requesting direct PII reply"
        ],
        safeAction:
          "Check your actual shopping accounts directly. Never reply to unexpected courier emails with your phone number or address."
      }
    },
    {
      id: "sim_beg_05",
      difficulty: "beginner",
      category: "phishing_links",
      categoryLabel: CATEGORY_LABEL_MAP.phishing_links,
      channel: "SMS",
      sender: "+1-555-0188",
      timestamp: "Today, 03:40 PM",
      message:
        "URGENT: Your CrestPay wallet is LOCKED due to suspicious activity. Verify your PIN and card within 20 minutes to avoid permanent freeze: hxxps://crestpay-secure-login.invalid/unlock",
      correctVerdict: "scam",
      clues: [
        {
          id: "c1",
          text: "Forces panic with a 20-minute countdown and demands sensitive PIN/card credentials",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Directs to an unofficial lookalike domain (.invalid) from a random mobile number",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Any link starting with HTTPS/hxxps is guaranteed to be owned by CrestPay",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Payment wallets permanently delete user balances if an SMS link is ignored for 20 minutes",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a classic credential-harvesting smishing scam. No legitimate financial service demands your PIN and card details through an external SMS link under a 20-minute threat.",
        tactics: [
          "Artificial urgency (20-minute countdown)",
          "Fear of permanent account lock",
          "Brand spoofing via lookalike domain"
        ],
        redFlags: [
          "Sent from +1-555-0188 instead of an official short sender ID",
          "Lookalike domain: crestpay-secure-login.invalid",
          "Explicit demand for PIN and card entry"
        ],
        safeAction:
          "Do not tap the link. Delete the SMS and verify your wallet status solely inside the official CrestPay mobile app."
      }
    },
    {
      id: "sim_beg_06",
      difficulty: "beginner",
      category: "upi_payment",
      categoryLabel: CATEGORY_LABEL_MAP.upi_payment,
      channel: "UPI App",
      sender: "prize.claim@exampleupi",
      timestamp: "Today, 04:15 PM",
      message:
        "Congratulations! You won a Rs. 5,000 MetroMart Festive Cashback! Approve this UPI collect request of Rs. 5,000 and enter your UPI PIN to receive the reward instantly.",
      correctVerdict: "scam",
      clues: [
        {
          id: "c1",
          text: "Entering your UPI PIN on a collect request always sends money out rather than receiving it",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Unsolicited prize notice originates from an unverified handle (prize.claim@exampleupi)",
          isCorrect: true
        },
        {
          id: "c3",
          text: "You must type your UPI PIN to authorize incoming cashback deposits",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Festive cashback rewards always arrive as pending collect requests",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a textbook UPI Collect Request scam. By fundamental UPI design, you NEVER enter your UPI PIN to receive money—entering your PIN authorizes a debit from your bank account.",
        tactics: [
          "Reward / lottery bait ('Rs. 5,000 Cashback')",
          "Exploiting confusion between receiving funds and approving a collect request"
        ],
        redFlags: [
          "Collect request claims you will 'receive' money by approving and entering PIN",
          "Unverified handle: prize.claim@exampleupi"
        ],
        safeAction:
          "Decline and block the collect request immediately inside your UPI app. Never enter your UPI PIN to accept money."
      }
    },

    // =========================================================================
    // INTERMEDIATE TIER (6 Scenarios: 2 legitimate, 2 suspicious, 2 scam)
    // =========================================================================
    {
      id: "sim_int_01",
      difficulty: "intermediate",
      category: "legitimate_baseline",
      categoryLabel: CATEGORY_LABEL_MAP.legitimate_baseline,
      channel: "SMS",
      sender: "VERIDN",
      timestamp: "Today, 09:48 AM",
      message:
        "Veridian Credit Union: INR 1,249.00 debited from A/c XX8192 via UPI on 01-Dec-26 (Ref: 633519048211). If you did not authorize this, call the number on the back of your card.",
      correctVerdict: "legitimate",
      clues: [
        {
          id: "c1",
          text: "Contains zero clickable URLs and instructs calling the number on your physical card",
          isCorrect: true
        },
        {
          id: "c2",
          text: "References masked account digits (XX8192) and a standard reference ID without panic deadlines",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Any SMS mentioning 'debited' and 'did not authorize' is automatically phishing",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Authentic debit alerts always provide a fast dispute hyperlink inside the SMS",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a legitimate automated debit alert. Even though words like 'debited' and 'did not authorize' sound alarming, the message contains no phishing links and points strictly to your card-back helpline.",
        tactics: ["None — standard real-time banking ledger notification"],
        redFlags: ["No malicious URLs, fake helplines, or credential prompts"],
        safeAction:
          "Verify whether you made this INR 1,249.00 UPI payment inside your Veridian app. If unfamiliar, call the official number printed on your debit card."
      }
    },
    {
      id: "sim_int_02",
      difficulty: "intermediate",
      category: "legitimate_baseline",
      categoryLabel: CATEGORY_LABEL_MAP.legitimate_baseline,
      channel: "Email",
      sender: "security@northstarbank.example",
      timestamp: "Today, 12:10 PM",
      message:
        "Monthly Security Reminder: Your NorthStar Bank statement password format remains unchanged. Statements can be downloaded anytime by signing into your official NorthStar Bank mobile app. This alert notice expires from archive view in 30 days.",
      correctVerdict: "legitimate",
      clues: [
        {
          id: "c1",
          text: "Instructs opening your existing official mobile app with zero embedded login links",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Asks for zero passwords, PINs, OTPs, or reply information",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Using the words 'password' and 'expires' proves this email is a credential trap",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Banks are prohibited from sending monthly security reminders without attached PDFs",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a benign informational reminder. Surface keywords like 'password' and 'expires' can trigger false alarms, so always inspect whether a message actually asks you to click an external link or hand over secrets.",
        tactics: ["None — informational hygiene communication"],
        redFlags: ["No link, no attachment, and no credential solicitation"],
        safeAction:
          "No action needed. When checking statements, always open your saved NorthStar Bank app directly."
      }
    },
    {
      id: "sim_int_03",
      difficulty: "intermediate",
      category: "job_offers",
      categoryLabel: CATEGORY_LABEL_MAP.job_offers,
      channel: "WhatsApp",
      sender: "+91-90000-01419",
      timestamp: "Today, 02:55 PM",
      message:
        "Hi! I'm Maya from BrightWave Talent. Your resume matched a remote Product Reviewer role paying Rs. 1,800-3,500 daily for liking partner listings. Share your age and bank city to receive the onboarding form.",
      correctVerdict: "suspicious",
      clues: [
        {
          id: "c1",
          text: "Promises high daily payouts (Rs. 1,800-3,500/day) for simple listing likes via WhatsApp",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Unverified recruiter asks for personal details outside a formal corporate hiring portal",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Because no upfront deposit has been demanded yet, the job offer is safe to accept",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Legitimate companies routinely pay Rs. 3,500 daily to strangers for liking listings",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This message matches the opening stage of a WhatsApp 'Task Scam'. Scammers often pay tiny initial amounts or build rapport before demanding 'prepaid task deposits' that are never refunded.",
        tactics: [
          "Too-good-to-be-true compensation bait",
          "Informal WhatsApp recruitment without official application history"
        ],
        redFlags: [
          "Unsolicited remote work offer from +91-90000-01419",
          "High pay for low-skill 'like' tasks",
          "Requesting bank city and personal data over chat"
        ],
        safeAction:
          "Do not share personal or banking details. Block unsolicited task-based job outreach and verify employers only via official company career portals."
      }
    },
    {
      id: "sim_int_04",
      difficulty: "intermediate",
      category: "investment_crypto",
      categoryLabel: CATEGORY_LABEL_MAP.investment_crypto,
      channel: "WhatsApp",
      sender: "+91-90000-01452",
      timestamp: "Today, 04:05 PM",
      message:
        "Aapka number Apex FinServe VIP Commodity Group mein add kiya gaya hai. Hamare SEBI-style analyst daily 2-3% intraday tips share karte hain. Free trial signals ke liye JOIN reply karein.",
      correctVerdict: "suspicious",
      clues: [
        {
          id: "c1",
          text: "Unsolicited group invite promises unrealistic 2-3% daily intraday returns",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Uses vague 'SEBI-style' phrasing rather than verifiable regulatory registration details",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Offering a 'free trial' guarantees no financial risk can occur later",
          isCorrect: false
        },
        {
          id: "c4",
          text: "VIP WhatsApp signal groups are officially licensed by financial regulators",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This Hinglish outreach is highly suspicious. Fraudulent trading syndicates lure victims into VIP chat groups with 'free trial' tips before steering them toward fake trading apps or paid pump-and-dump schemes.",
        tactics: [
          "Guaranteed / consistent return claims (2-3% daily)",
          "Borrowed regulatory credibility ('SEBI-style')",
          "Zero-risk 'Free trial' foot-in-the-door"
        ],
        redFlags: [
          "Unsolicited addition to an investment group",
          "Unrealistic compounded return promises",
          "Vague non-official phrasing ('SEBI-style analyst')"
        ],
        safeAction:
          "Exit and report the group. Never join unsolicited WhatsApp trading tips or deposit funds into unfamiliar investment platforms."
      }
    },
    {
      id: "sim_int_05",
      difficulty: "intermediate",
      category: "bank_impersonation",
      categoryLabel: CATEGORY_LABEL_MAP.bank_impersonation,
      channel: "SMS",
      sender: "+91-90000-01477",
      timestamp: "Today, 05:18 PM",
      message:
        "Dear Customer, aapka NorthStar Bank KYC aaj raat 11:59 PM par expire ho raha hai. Account block hone se bachane ke liye turant PAN update karein: hxxp://nsbank-kyc-update.test/form",
      correctVerdict: "scam",
      clues: [
        {
          id: "c1",
          text: "Creates artificial panic with an 11:59 PM cutoff threatening an immediate account block",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Sent from a personal mobile number (+91-90000-01477) with an unencrypted lookalike link (.test)",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Banks commonly send PAN update links over insecure hxxp:// links from personal SIM cards",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Because the message greets you as 'Dear Customer', it must come from your bank",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a Hinglish KYC suspension scam. Threat actors exploit fear of sudden bank account blocks at midnight to steal PAN details, banking logins, and OTPs on fake web forms.",
        tactics: [
          "Midnight deadline pressure ('aaj raat 11:59 PM')",
          "Threat of sudden account freeze",
          "Bank authority impersonation in Hinglish"
        ],
        redFlags: [
          "Personal mobile sender: +91-90000-01477",
          "Unofficial lookalike link: hxxp://nsbank-kyc-update.test/form",
          "Demands urgent PAN update via web form"
        ],
        safeAction:
          "Never open KYC links in SMS messages. Check KYC status strictly inside your official NorthStar Bank app or at a physical branch."
      }
    },
    {
      id: "sim_int_06",
      difficulty: "intermediate",
      category: "delivery_scams",
      categoryLabel: CATEGORY_LABEL_MAP.delivery_scams,
      channel: "SMS",
      sender: "+91-90000-01463",
      timestamp: "Today, 06:42 PM",
      message:
        "Horizon Parcels: Aapka parcel warehouse par hold hai kyunki address adhura hai. Rs. 49 redelivery charge pay karke address update karein: hxxps://horizon-parcel-pay.invalid/fee",
      correctVerdict: "scam",
      clues: [
        {
          id: "c1",
          text: "Demands a small Rs. 49 micro-fee via an external SMS link to steal card/UPI credentials",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Uses a suspicious lookalike domain (.invalid) sent from a random personal number",
          isCorrect: true
        },
        {
          id: "c3",
          text: "A Rs. 49 charge is too small to be part of a credential or card theft operation",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Couriers hold prepaid packages until customers pay extra fees on random web links",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a Hinglish courier micro-fee phishing scam. Attackers charge a tiny, plausible fee (Rs. 49) solely to trick victims into entering full debit/credit card numbers and OTPs on a rogue checkout page.",
        tactics: [
          "Low-friction micro-fee bait (Rs. 49)",
          "Package hold pretext ('address adhura hai')"
        ],
        redFlags: [
          "Sent from +91-90000-01463 without order or AWB number",
          "Lookalike domain: horizon-parcel-pay.invalid",
          "Requests online fee payment for an incomplete address"
        ],
        safeAction:
          "Ignore and delete the SMS. Check any real orders exclusively inside the merchant or official courier website."
      }
    },

    // =========================================================================
    // ADVANCED TIER (6 Scenarios: 2 legitimate, 2 suspicious, 2 scam)
    // =========================================================================
    {
      id: "sim_adv_01",
      difficulty: "advanced",
      category: "legitimate_baseline",
      categoryLabel: CATEGORY_LABEL_MAP.legitimate_baseline,
      channel: "Email",
      sender: "billing-noreply@crestpay.example",
      timestamp: "Today, 08:15 AM",
      message:
        "CrestPay AutoPay Notice: Your recurring subscription of INR 499.00 for CloudVault Storage is scheduled for 03-Dec-26. No action is needed to keep AutoPay active. To cancel or review mandates, open CrestPay App > AutoPay Settings.",
      correctVerdict: "legitimate",
      clues: [
        {
          id: "c1",
          text: "Provides advance AutoPay pre-debit notice with zero embedded links or callback numbers",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Instructs reviewing or canceling mandates strictly inside the official app's AutoPay Settings",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Any advance notice of an INR 499 deduction is a fake renewal invoice scam",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Genuine billing emails always provide a 1-click phone number to call for refunds",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a legitimate regulatory pre-debit AutoPay notification. Unlike fake invoice scams (which urge calling a spoofed refund helpline), genuine notices avoid external links and guide you to in-app settings.",
        tactics: ["None — standard recurring payment pre-notification"],
        redFlags: ["No spoofed support numbers, no external links, no urgency demands"],
        safeAction:
          "If you recognize CloudVault Storage, no action is needed. If you wish to cancel, open the CrestPay app manually and check AutoPay Settings."
      }
    },
    {
      id: "sim_adv_02",
      difficulty: "advanced",
      category: "legitimate_baseline",
      categoryLabel: CATEGORY_LABEL_MAP.legitimate_baseline,
      channel: "SMS",
      sender: "NPCI-UP",
      timestamp: "Today, 09:02 AM",
      message:
        "Nimbus Wallet Alert: You requested to reset your UPI MPIN. If NOT initiated by you, immediately block UPI inside Nimbus Wallet > Security > Freeze UPI or call your bank via the card-back helpline. OTP: 319044 (expires in 3 mins).",
      correctVerdict: "legitimate",
      clues: [
        {
          id: "c1",
          text: "Directs defensive freeze steps strictly to in-app Security menus and your card-back helpline",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Includes zero clickable URLs and never asks you to forward or input the OTP externally",
          isCorrect: true
        },
        {
          id: "c3",
          text: "The phrase 'expires in 3 mins' paired with 'MPIN' proves this SMS is a phishing lure",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Authentic security alerts never advise users how to freeze UPI inside their own app",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a legitimate security alert containing an OTP and an urgent defensive warning. Notice the crucial distinction: it has NO link and NO phone number—so if you did not request an MPIN reset, it gives safe self-service steps to lock down your account immediately.",
        tactics: ["None — legitimate account protection alert"],
        redFlags: ["No external URL, no callback trap; however, verify in-app if unexpected"],
        safeAction:
          "If you did not trigger this MPIN reset, immediately open Nimbus Wallet > Security > Freeze UPI and contact your bank using the card-back phone number."
      }
    },
    {
      id: "sim_adv_03",
      difficulty: "advanced",
      category: "phishing_links",
      categoryLabel: CATEGORY_LABEL_MAP.phishing_links,
      channel: "Email",
      sender: "it-helpdesk@corp-sso.example",
      timestamp: "Today, 11:12 AM",
      message:
        "Quarterly Workspace Policy Update: Single Sign-On certificates will rotate this Friday. Please confirm whether your department still uses legacy VPN token sync by visiting hxxps://sso-status.corp-sso.example/check during business hours.",
      correctVerdict: "suspicious",
      clues: [
        {
          id: "c1",
          text: "Calm IT maintenance email still directs employees to click an external SSO check link",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Requires independent out-of-band confirmation via your company intranet or IT ticket desk",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Polite tone with no aggressive countdown guarantees the SSO link is completely safe",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Visiting an SSO status page from an email cannot be part of token theft",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This corporate email is suspicious. Modern enterprise phishing often drops obvious panic and typos, mimicking calm IT certificate notices to capture SSO credentials or MFA session tokens.",
        tactics: [
          "Low-urgency corporate IT pretext ('Quarterly Policy Update')",
          "Internal authority mimicry ('it-helpdesk')"
        ],
        redFlags: [
          "Directs to an SSO verification URL inside an email",
          "Lacks internal ticket reference or verified intranet path"
        ],
        safeAction:
          "Do not click the link in the email. Open your known corporate IT service portal from your browser bookmarks or message your IT administrator directly."
      }
    },
    {
      id: "sim_adv_04",
      difficulty: "advanced",
      category: "upi_payment",
      categoryLabel: CATEGORY_LABEL_MAP.upi_payment,
      channel: "WhatsApp",
      sender: "+91-90000-01431",
      timestamp: "Today, 01:45 PM",
      message:
        "Hello, I accidentally sent INR 3,500 to your number via Nimbus Wallet by mistake (Ref #NW-4019). Please check if you see it and send it back to family.helper@exampleupi when free, really sorry for the trouble.",
      correctVerdict: "suspicious",
      clues: [
        {
          id: "c1",
          text: "Claims an accidental transfer and asks for a manual refund to a third-party handle (family.helper@exampleupi)",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Could be a fake credit pretext or mule-reversal trap requiring direct bank ledger verification",
          isCorrect: true
        },
        {
          id: "c3",
          text: "You should immediately transfer INR 3,500 back based on the sender's reference number alone",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Asking to refund to a different UPI handle ('family.helper') is standard UPI reversal procedure",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This 'accidental UPI transfer' scenario is suspicious and requires strict verification. Scammers either send spoofed credit alerts or transfer fraudulent funds and coerce victims into wiring clean money back to a third-party mule handle before a chargeback hits.",
        tactics: [
          "Guilt and politeness exploitation ('really sorry for the trouble')",
          "Redirecting return funds to a separate handle (family.helper@exampleupi)"
        ],
        redFlags: [
          "Requests returning funds to a different UPI handle",
          "Provides an unverified reference code over WhatsApp"
        ],
        safeAction:
          "Never trust chat screenshots or WhatsApp reference numbers. Check your actual bank account statement directly; if an unknown credit truly occurred, ask the sender to raise an official wrong-credit reversal through their bank."
      }
    },
    {
      id: "sim_adv_05",
      difficulty: "advanced",
      category: "investment_crypto",
      categoryLabel: CATEGORY_LABEL_MAP.investment_crypto,
      channel: "WhatsApp",
      sender: "+1-555-0194",
      timestamp: "Today, 03:20 PM",
      message:
        "Executive Crypto Arbitrage Desk: Your portfolio on CrestTrade Pro has accrued $14,820 USDT profit. To unlock Tier-1 withdrawal and clear smart-contract gas validation, deposit $650 USDT to treasury address before 6 PM UTC.",
      correctVerdict: "scam",
      clues: [
        {
          id: "c1",
          text: "Demands an upfront $650 USDT 'gas validation' payment to unlock fabricated $14,820 profits",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Applies a 6 PM UTC deadline to force irreversible cryptocurrency transfers",
          isCorrect: true
        },
        {
          id: "c3",
          text: "Legitimate trading platforms require victims to deposit external USDT before deducting gas fees",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Seeing a $14,820 balance on a web dashboard proves real withdrawable profit exists",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is a classic advance-fee crypto ('Pig Butchering') withdrawal scam. Fake trading platforms display inflated fictional profits and repeatedly invent withdrawal taxes, gas validations, or AML unlock fees to drain more deposits.",
        tactics: [
          "Advance-fee entrapment ($650 to unlock $14,820)",
          "Technical jargon intimidation ('smart-contract gas validation')",
          "Same-day UTC cutoff urgency"
        ],
        redFlags: [
          "Requires depositing new funds to withdraw existing profits",
          "Irreversible cryptocurrency transfer demand via WhatsApp desk"
        ],
        safeAction:
          "Stop all communication and send zero funds. Legitimate exchanges deduct network fees directly from your existing balance."
      }
    },
    {
      id: "sim_adv_06",
      difficulty: "advanced",
      category: "job_offers",
      categoryLabel: CATEGORY_LABEL_MAP.job_offers,
      channel: "Email",
      sender: "ceo.office@veridian-exec.invalid",
      timestamp: "Today, 05:05 PM",
      message:
        "Hi, I'm stuck in an off-site regulatory briefing and my mobile is on silent. I need you to quietly purchase 4 Veridian Gift Vouchers (INR 5,000 each) for an urgent client honorarium and email me the voucher PINs within 30 mins. Confidentiality appreciated.",
      correctVerdict: "scam",
      clues: [
        {
          id: "c1",
          text: "Impersonates an unreachable executive requesting untraceable gift voucher PINs by email",
          isCorrect: true
        },
        {
          id: "c2",
          text: "Enforces secrecy ('quietly', 'Confidentiality') and a 30-minute rush from a lookalike .invalid domain",
          isCorrect: true
        },
        {
          id: "c3",
          text: "A confidential request from an executive email justifies bypassing standard procurement controls",
          isCorrect: false
        },
        {
          id: "c4",
          text: "Paying client honorariums via emailed gift voucher PINs is normal corporate finance policy",
          isCorrect: false
        }
      ],
      explanation: {
        summary:
          "This is an Executive Business Email Compromise (BEC) gift-card scam. Attackers spoof leadership domains, invent a reason why they cannot take phone calls, enforce secrecy to isolate the employee from colleagues, and demand irreversible voucher PINs.",
        tactics: [
          "Authority impersonation (CEO Office)",
          "Isolation & secrecy ('quietly', 'Confidentiality appreciated')",
          "Pretext for avoiding voice verification ('mobile is on silent')",
          "Untraceable payment instrument (gift voucher PINs)"
        ],
        redFlags: [
          "Lookalike sender domain: veridian-exec.invalid",
          "Gift voucher PIN solicitation via email",
          "30-minute urgent bypass of finance procedures"
        ],
        safeAction:
          "Never purchase gift cards or transmit voucher PINs based on an email. Verify any urgent executive financial request via a known internal voice line or official finance approval workflow."
      }
    }
  ];

  /**
   * Fisher-Yates shuffle using provided rng function (defaults to Math.random).
   */
  function shuffleWithRng(items, rng) {
    const arr = items.slice();
    const randomFn = typeof rng === "function" ? rng : Math.random;
    for (let i = arr.length - 1; i > 0; i--) {
      const r = randomFn();
      const j = Math.floor(Math.max(0, Math.min(0.999999999, r)) * (i + 1));
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  /**
   * Select training scenarios by difficulty and optional category.
   * - When category === "all": selects all 6 scenarios for difficulty (exact 2:2:2 verdict balance) and shuffles them.
   * - When a specific category is chosen: prefers selected difficulty, falling back across difficulties if needed
   *   so at least 2-6 scenarios are returned.
   */
  function selectSessionScenarios(difficulty, category = "all", rng = Math.random) {
    const normDiff = DIFFICULTY_LEVELS.includes(difficulty) ? difficulty : "beginner";
    const normCat = category || "all";

    if (normCat === "all") {
      const diffMatches = SCENARIOS.filter((s) => s.difficulty === normDiff);
      return shuffleWithRng(diffMatches, rng);
    }

    const inDiff = SCENARIOS.filter((s) => s.category === normCat && s.difficulty === normDiff);
    if (inDiff.length >= 2) {
      return shuffleWithRng(inDiff, rng);
    }

    const otherDiffs = SCENARIOS.filter((s) => s.category === normCat && s.difficulty !== normDiff);
    const combined = inDiff.concat(otherDiffs).slice(0, 6);
    return shuffleWithRng(combined, rng);
  }

  /**
   * Evaluate a user's classification & forensic clue selections deterministically.
   * - Verdict Score: 0-60 pts via exact 3x3 matrix.
   * - Clue Score: 0-40 pts (+20 valid, -10 distractor, deduplicated, clamped [0, 40]).
   */
  function evaluateSimulationAttempt(scenario, userVerdict, selectedClueIds) {
    if (!scenario || !VERDICT_SCORE_MATRIX[scenario.correctVerdict]) {
      throw new Error("Invalid scenario object provided to evaluateSimulationAttempt.");
    }

    const normUserVerdict = VERDICT_TYPES.includes(userVerdict) ? userVerdict : "";
    const row = VERDICT_SCORE_MATRIX[scenario.correctVerdict];
    const verdictScore = Object.prototype.hasOwnProperty.call(row, normUserVerdict)
      ? row[normUserVerdict]
      : 0;

    const clues = Array.isArray(scenario.clues) ? scenario.clues : [];
    const clueMap = {};
    clues.forEach((c) => {
      clueMap[c.id] = c;
    });

    const selectedSet = new Set();
    if (Array.isArray(selectedClueIds)) {
      selectedClueIds.forEach((cid) => {
        if (typeof cid === "string" && Object.prototype.hasOwnProperty.call(clueMap, cid)) {
          selectedSet.add(cid);
        }
      });
    }

    let correctCount = 0;
    let incorrectCount = 0;
    const clueBreakdown = clues.map((c) => {
      const wasSelected = selectedSet.has(c.id);
      let pointsDelta = 0;
      if (wasSelected) {
        if (c.isCorrect) {
          correctCount++;
          pointsDelta = 20;
        } else {
          incorrectCount++;
          pointsDelta = -10;
        }
      }
      return {
        id: c.id,
        text: c.text,
        isCorrect: Boolean(c.isCorrect),
        wasSelected: wasSelected,
        pointsDelta: pointsDelta
      };
    });

    const rawClueScore = 20 * correctCount - 10 * incorrectCount;
    const clueScore = Math.max(0, Math.min(40, rawClueScore));
    const totalScore = verdictScore + clueScore;

    const isExactVerdict = normUserVerdict === scenario.correctVerdict;
    const isPartialVerdict = !isExactVerdict && verdictScore > 0;

    return {
      scenarioId: scenario.id,
      category: scenario.category,
      categoryLabel: scenario.categoryLabel,
      difficulty: scenario.difficulty,
      userVerdict: normUserVerdict,
      correctVerdict: scenario.correctVerdict,
      verdictScore: verdictScore,
      clueScore: clueScore,
      totalScore: totalScore,
      maxScore: 100,
      isExactVerdict: isExactVerdict,
      isPartialVerdict: isPartialVerdict,
      clueBreakdown: clueBreakdown,
      explanation: scenario.explanation
    };
  }

  /**
   * Compute aggregate end-of-session metrics across attempts.
   */
  function computeSessionSummary(attempts) {
    const list = Array.isArray(attempts) ? attempts : [];
    const totalAttempts = list.length;
    const maxPoints = totalAttempts * 100;
    let totalPoints = 0;

    let threatTotal = 0;
    let threatExact = 0;
    let legitTotal = 0;
    let legitExact = 0;

    const missedScenarioIds = [];
    const categoryBreakdown = {};

    list.forEach((att) => {
      const pts = typeof att.totalScore === "number" ? att.totalScore : 0;
      totalPoints += pts;

      if (pts < 60 && att.scenarioId) {
        missedScenarioIds.push(att.scenarioId);
      }

      if (att.correctVerdict === "legitimate") {
        legitTotal++;
        if (att.isExactVerdict) legitExact++;
      } else if (att.correctVerdict === "suspicious" || att.correctVerdict === "scam") {
        threatTotal++;
        if (att.isExactVerdict) threatExact++;
      }

      const cat = att.category || "unknown";
      if (!categoryBreakdown[cat]) {
        categoryBreakdown[cat] = {
          category: cat,
          categoryLabel: att.categoryLabel || CATEGORY_LABEL_MAP[cat] || cat,
          attempts: 0,
          totalPoints: 0,
          maxPoints: 0,
          percentage: 0,
          exactMatches: 0
        };
      }
      const cb = categoryBreakdown[cat];
      cb.attempts++;
      cb.totalPoints += pts;
      cb.maxPoints += 100;
      if (att.isExactVerdict) cb.exactMatches++;
      cb.percentage = cb.maxPoints > 0 ? Math.round((cb.totalPoints / cb.maxPoints) * 100) : 0;
    });

    const percentage = maxPoints > 0 ? Math.round((totalPoints / maxPoints) * 100) : 0;
    const threatCatchRate = threatTotal > 0 ? Math.round((threatExact / threatTotal) * 100) : null;
    const legitimateAccuracy = legitTotal > 0 ? Math.round((legitExact / legitTotal) * 100) : null;

    return {
      totalAttempts: totalAttempts,
      totalPoints: totalPoints,
      maxPoints: maxPoints,
      percentage: percentage,
      threatCatchRate: threatCatchRate,
      threatCount: threatTotal,
      legitimateAccuracy: legitimateAccuracy,
      legitimateCount: legitTotal,
      missedScenarioIds: missedScenarioIds,
      categoryBreakdown: categoryBreakdown
    };
  }

  root.SHILD_SIMULATION_SCENARIOS = {
    CATEGORIES: SIMULATION_CATEGORIES,
    CATEGORY_LABEL_MAP: CATEGORY_LABEL_MAP,
    DIFFICULTY_LEVELS: DIFFICULTY_LEVELS,
    VERDICT_TYPES: VERDICT_TYPES,
    VERDICT_SCORE_MATRIX: VERDICT_SCORE_MATRIX,
    SCENARIOS: SCENARIOS,
    selectSessionScenarios: selectSessionScenarios,
    evaluateSimulationAttempt: evaluateSimulationAttempt,
    computeSessionSummary: computeSessionSummary
  };
})(typeof window !== "undefined" ? window : globalThis);
