/**
 * CyberShield WAF (Dual-Engine AI Web Application Firewall)
 * Designed for OWASP Prevention & Zero-Day Mitigation
 */

class CyberShieldWAF {
  constructor() {
    this.initRules();
    this.threatLog = [];
  }

  // ============================================
  // ENGINE 1: RULE-BASED MODULE (Known Threats)
  // ============================================
  initRules() {
    this.signatures = {
      // A03: Injection (SQLi)
      SQL_INJECTION: [
        /(?:\b(?:alter|create|delete|drop|exec|execute|insert|merge|select|update|union)\b)/i,
        /(\%27)|(\')|(\-\-)|(\%23)|(#)/i,
        /(?:\b(?:and|or)\b\s+\d+\s*=\s*\d+)/i
      ],
      // A03: Injection (Command & OS)
      COMMAND_INJECTION: [
        /(?:;|\|\||&&|\n|\r)\s*(?:ls|cat|pwd|whoami|echo|ping|wget|curl|nc|bash|sh)\b/i,
        /(?:\$\(.*\)|\`.*\`|<.*>)/i
      ],
      // A03: Injection (XSS - Cross Site Scripting)
      XSS_INJECTION: [
        /(?:<|\%3C)\s*script\b[^>]*>(.*?)<\s*\/\s*script\s*(?:>|\%3E)/i,
        /(?:<|\%3C).*?\bon[A-Z_a-z]+\s*=\s*(['"]).*?\1/i,
        /javascript\s*:/i,
        /(?:<|\%3C)(?:iframe|object|embed|applet)\b/i
      ],
      // A01: Broken Access Control (Path Traversal)
      PATH_TRAVERSAL: [
        /(?:\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\\)/i,
        /etc\/(?:passwd|shadow|group|hosts)/i,
        /windows\\(?:system32|system.ini|win.ini)/i
      ],
      // A10: Server-Side Request Forgery (SSRF)
      SSRF_ATTEMPT: [
        /169\.254\.169\.254/i,   // AWS / Cloud Metadata
        /127\.0\.0\.1|localhost/i, // Loopback
        /file:\/\//i
      ]
    };
  }

  runRuleEngine(payload) {
    for (const [threatType, patterns] of Object.entries(this.signatures)) {
      for (const pattern of patterns) {
        if (pattern.test(payload)) {
          return { blocked: true, module: 'Rule-Based', threat: threatType, reason: `Matched Signature: ${pattern}` };
        }
      }
    }
    return { blocked: false };
  }

  // ============================================
  // ENGINE 2: AI DEDUCTION MODULE (Zero-Day)
  // ============================================
  
  // Calculate Shannon Entropy (Detects heavy encryption/obfuscation)
  calculateEntropy(str) {
    const len = str.length;
    if (len === 0) return 0;
    const frequencies = {};
    for (let i = 0; i < len; i++) {
        const char = str[i];
        frequencies[char] = (frequencies[char] || 0) + 1;
    }
    let entropy = 0;
    for (const count of Object.values(frequencies)) {
        const p = count / len;
        entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  // Detect unusual distribution of special characters (e.g. bypassing filters)
  calculateSpecialCharDensity(str) {
    const specialChars = str.match(/[^a-zA-Z0-9\s]/g);
    if (!specialChars) return 0;
    return specialChars.length / str.length;
  }

  runAIDeductionEngine(payload) {
    const entropy = this.calculateEntropy(payload);
    const specialDensity = this.calculateSpecialCharDensity(payload);
    
    // Heuristic Thresholds (Tuned for Web Payloads)
    const MAX_SAFE_ENTROPY = 4.8; // High entropy usually means encrypted/packed shellcode
    const MAX_SAFE_SPECIAL_DENSITY = 0.35; // If > 35% of string is symbols, highly suspicious

    if (payload.length > 50 && entropy > MAX_SAFE_ENTROPY) {
      return { blocked: true, module: 'AI-Anomaly', threat: 'ZERO-DAY_OBFUSCATION', reason: `High Entropy Detected (${entropy.toFixed(2)} bits)` };
    }

    if (payload.length > 15 && specialDensity > MAX_SAFE_SPECIAL_DENSITY) {
      return { blocked: true, module: 'AI-Anomaly', threat: 'ZERO-DAY_FILTER_EVASION', reason: `Abnormal Syntax Density (${(specialDensity * 100).toFixed(0)}%)` };
    }

    // Length Outlier (extremely long payloads often cause buffer overflows or WAF regex DOS)
    if (payload.length > 5000) {
      return { blocked: true, module: 'AI-Anomaly', threat: 'PAYLOAD_LENGTH_OUTLIER', reason: `Payload Exceeds Baseline Limits (${payload.length} bytes)` };
    }

    return { blocked: false };
  }

  // ============================================
  // MASTER WAF DISPATCHER
  // ============================================
  analyzeTraffic(ip, endpoint, payload) {
    // 1. FAST PATH: Check Rule-Based Engine First
    let result = this.runRuleEngine(payload);
    
    // 2. DEEP INSPECTION: If Rules pass, run AI Anomaly Engine
    if (!result.blocked) {
      result = this.runAIDeductionEngine(payload);
    }

    // Log the event
    const timestamp = new Date().toISOString();
    const logEntry = { timestamp, ip, endpoint, payloadSize: payload.length, ...result };
    
    if (result.blocked) {
      this.threatLog.unshift(logEntry); // Add to top of live feed
      if(this.threatLog.length > 100) this.threatLog.pop(); // Keep array size small
    }

    return logEntry;
  }
}

// Global Export
window.CyberGlobalWAF = new CyberShieldWAF();
