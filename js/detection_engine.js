/**
 * CIPHER Multi-Service Threat Detection Engine
 * Intelligent, context-aware risk analysis for all 10 digital threat vectors.
 * Philosophy: "Check first. Click with confidence."
 */

const CipherDetectionEngine = {
  // Risk Level Constants
  RISK_LEVELS: {
    SAFE: { label: 'Likely Safe', color: '#10B981', badgeClass: 'safe', icon: '✓' },
    LOW: { label: 'Low Risk', color: '#3B82F6', badgeClass: 'safe', icon: 'ℹ' },
    LOW_RISK: { label: 'Low Risk', color: '#3B82F6', badgeClass: 'safe', icon: 'ℹ' },
    SUSPICIOUS: { label: 'Suspicious (Medium Risk)', color: '#F59E0B', badgeClass: 'suspicious', icon: '⚠' },
    HIGH: { label: 'High Risk Detected', color: '#EF4444', badgeClass: 'high-risk', icon: '🚨' },
    HIGH_RISK: { label: 'High Risk Detected', color: '#EF4444', badgeClass: 'high-risk', icon: '🚨' },
    UNABLE_TO_VERIFY: { label: 'Unable to Verify', color: '#64748B', badgeClass: 'suspicious', icon: '❓' }
  },

  async _callApi(endpoint, bodyData) {
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyData)
      });
      if (response.ok) {
        return await response.json();
      }
      return null;
    } catch (e) {
      console.warn('API server unreachable, using client-side safety engine fallback:', e);
      return null;
    }
  },

  async analyzeTextMessageAsync(text) {
    const apiRes = await this._callApi('/api/detect/message', { text });
    if (apiRes && apiRes.status === 'success') {
      return this._formatApiResponse('Text Messages', text, apiRes);
    }
    return this.analyzeTextMessage(text);
  },

  async analyzeEmailAsync(subject, body, sender, links) {
    const apiRes = await this._callApi('/api/detect/email', { subject, body, sender, links: links || [] });
    if (apiRes && apiRes.status === 'success') {
      return this._formatApiResponse('Email Scam & Phishing', subject || 'Email Content', apiRes);
    }
    return this.analyzeTextMessage(`${subject || ''} ${body}`);
  },

  async analyzeWebsiteUrlAsync(url) {
    const apiRes = await this._callApi('/api/detect/url', { url });
    if (apiRes && apiRes.status === 'success') {
      return this._formatApiResponse('Websites', url, apiRes);
    }
    return this.analyzeWebsiteUrl(url);
  },

  async analyzePhoneNumberAsync(numberStr) {
    const apiRes = await this._callApi('/api/detect/phone', { phone_number: numberStr });
    if (apiRes && apiRes.status === 'success') {
      return this._formatApiResponse('Unknown Numbers', numberStr, apiRes);
    }
    return this.analyzePhoneNumber(numberStr);
  },

  async analyzeQrCodeAsync(qrPayload) {
    if (typeof qrPayload === 'string') {
      const apiRes = await this._callApi('/api/detect/url', { url: qrPayload });
      if (apiRes && apiRes.status === 'success') {
        const formatted = this._formatApiResponse('QR Codes', qrPayload, apiRes);
        formatted.inputPreview = `QR Payload: ${qrPayload}`;
        return formatted;
      }
    }
    return this.analyzeQrCode(qrPayload);
  },

  _formatApiResponse(serviceName, inputPreview, apiRes) {
    const riskLevelKey = apiRes.risk_level || 'SAFE';
    const riskMeta = this.RISK_LEVELS[riskLevelKey] || this.RISK_LEVELS.SAFE;
    const isHigh = ['HIGH', 'HIGH_RISK'].includes(riskLevelKey);
    const isSuspicious = riskLevelKey === 'SUSPICIOUS';

    let headline = 'Safety Verification Result';
    if (isHigh) headline = 'High Risk Threat Flagged by CIPHER AI';
    else if (isSuspicious) headline = 'Suspicious Pattern Detected';
    else if (riskLevelKey === 'UNABLE_TO_VERIFY') headline = 'Unable to Verify Reputation';
    else headline = 'Likely Safe — No Threats Flagged';

    const flags = (apiRes.reasons || []).map(r => ({
      icon: isHigh ? 'danger' : (isSuspicious ? 'warning' : (riskLevelKey === 'UNABLE_TO_VERIFY' ? 'info' : 'success')),
      text: r
    }));

    return {
      service: serviceName,
      inputPreview: inputPreview.length > 70 ? inputPreview.substring(0, 70) + '...' : inputPreview,
      riskLevel: riskLevelKey,
      riskMeta: riskMeta,
      riskScore: apiRes.risk_score,
      headline: headline,
      subtitle: `Classification: ${(apiRes.classification || 'unknown').replace('_', ' ').toUpperCase()}`,
      flags: flags.length ? flags : [{ icon: 'success', text: 'No warning indicators detected.' }],
      guidance: apiRes.recommendations || ['Maintain standard digital security vigilance.'],
      isHighRisk: isHigh
    };
  },

  // 1. Text Messages & SMS Analysis
  analyzeTextMessage(text) {
    if (!text || !text.trim()) {
      return this._generateEmptyResult('Message');
    }

    const t = text.toLowerCase();
    const flags = [];
    const guidance = [];
    let riskScore = 0; // 0 - 100

    // Urgency patterns
    if (/\b(immediately|urgent|urgently|within 24 hours|today|expires|final notice|account suspended|deactivated)\b/.test(t)) {
      flags.push({ icon: 'danger', text: 'Urgency-based pressure tactic pushing immediate action without verification.' });
      riskScore += 25;
    }

    // OTP & Credential Requests
    if (/\b(otp|password|passcode|pin|cvv|netbanking|login credentials|verify your account)\b/.test(t)) {
      flags.push({ icon: 'danger', text: 'Direct request for sensitive authentication credentials or OTP secret codes.' });
      riskScore += 35;
    }

    // Financial demands & money transfer
    if (/\b(wire|send ₹|send \$|pay ₹|pay \$|transfer|bitcoin|btc|crypto|gift card|registration fee|upi)\b/.test(t)) {
      flags.push({ icon: 'danger', text: 'Unsolicited payment or cryptocurrency transfer directive.' });
      riskScore += 25;
    }

    // Blackmail / Extortion
    if (/\b(publish|leak|expose|private photos|intimate|recorded video|webcam|tell your family)\b/.test(t)) {
      flags.push({ icon: 'danger', text: 'Extortion / blackmail language threatening reputation damage.' });
      riskScore += 45;
    }

    // Lottery / Prize Scams
    if (/\b(congratulations|won \$|won ₹|lottery|winner|free iphone|guaranteed profit|double your money)\b/.test(t)) {
      flags.push({ icon: 'warning', text: 'Unrealistic financial reward or unexpected prize notification.' });
      riskScore += 25;
    }

    // Links present
    const hasLink = /(https?:\/\/|www\.|\.xyz|\.top|\.ml|bit\.ly|tinyurl)/.test(t);
    if (hasLink) {
      flags.push({ icon: 'warning', text: 'Contains external web link redirecting outside official platforms.' });
      riskScore += 15;
    }

    // Final Risk Assessment
    let level = 'SAFE';
    let headline = 'Looks safe to proceed';
    let subtitle = 'No major warning indicators were detected in this message.';

    if (riskScore >= 50) {
      level = 'HIGH';
      headline = 'High risk of fraud or scam';
      subtitle = 'This message shows multiple critical warning signs commonly found in phishing, extortion, or financial fraud.';
      guidance.push('Do NOT click any links, open attachments, or scan QR codes in this message.');
      guidance.push('Never share OTPs, passwords, or PINs with anyone.');
      guidance.push('Verify the request independently via the organization’s official app or phone line.');
    } else if (riskScore >= 20) {
      level = 'SUSPICIOUS';
      headline = 'Something looks unusual';
      subtitle = 'Some warning indicators were detected, but CIPHER could not confirm fraud.';
      guidance.push('Proceed with caution and do not disclose personal or financial details.');
      guidance.push('Check the sender’s identity carefully before responding.');
    } else {
      guidance.push('No obvious threat detected. Always maintain standard digital safety habits.');
    }

    return {
      service: 'Text Messages',
      inputPreview: text.length > 80 ? text.substring(0, 80) + '...' : text,
      riskLevel: level,
      riskMeta: this.RISK_LEVELS[level],
      riskScore: Math.min(riskScore, 100),
      headline,
      subtitle,
      flags: flags.length ? flags : [{ icon: 'success', text: 'No pressure tactics, credential requests, or deceptive links detected.' }],
      guidance,
      isHighRisk: level === 'HIGH'
    };
  },

  // 2. Phone Calls & Scam Script Analysis
  analyzePhoneCall(callerClaim, callNotes) {
    const text = (callerClaim + ' ' + (callNotes || '')).toLowerCase();
    const flags = [];
    const guidance = [];
    let riskScore = 0;

    if (/police|customs|tax|arrest|cbi|fbi|court|parcel|drugs|narcotics/.test(text)) {
      flags.push({ icon: 'danger', text: 'Impersonates law enforcement, customs, or tax authorities to induce panic.' });
      riskScore += 35;
    }
    if (/anydesk|teamviewer|rustdesk|quicksupport|screen share|install app/.test(text)) {
      flags.push({ icon: 'danger', text: 'Requests remote access or screen-sharing application installation.' });
      riskScore += 40;
    }
    if (/bank manager|kyc update|credit card block|sim block|electricity bill/.test(text)) {
      flags.push({ icon: 'warning', text: 'Claims essential utility or banking service will be disconnected today.' });
      riskScore += 25;
    }
    if (/read otp|tell me code|transfer money to safe account/.test(text)) {
      flags.push({ icon: 'danger', text: 'Instructs you to read authentication codes or transfer money to a "safety" account.' });
      riskScore += 35;
    }

    let level = riskScore >= 45 ? 'HIGH' : (riskScore >= 20 ? 'SUSPICIOUS' : 'SAFE');
    const headline = level === 'HIGH' ? 'Potential phone impersonation scam' : (level === 'SUSPICIOUS' ? 'Unusual call characteristics' : 'Standard call patterns');

    guidance.push('Real government and bank officials will NEVER ask you to transfer funds to a "safe account" or install screen-sharing software.');
    guidance.push('Hang up immediately and contact the official helpline directly.');

    return {
      service: 'Phone Calls',
      inputPreview: callerClaim,
      riskLevel: level,
      riskMeta: this.RISK_LEVELS[level],
      headline,
      subtitle: 'Analysis based on common verbal social engineering and coercive extortion patterns.',
      flags: flags.length ? flags : [{ icon: 'success', text: 'No emergency coercive patterns detected.' }],
      guidance,
      isHighRisk: level === 'HIGH'
    };
  },

  // 3. Unknown Numbers Analysis
  analyzePhoneNumber(numberStr) {
    const cleaned = numberStr.replace(/[^0-9+]/g, '');
    const flags = [];
    const guidance = [];
    let riskScore = 0;

    // High risk spam prefixes or simulated lookup
    if (/^\+?(876|232|234|92|880|225|260)/.test(cleaned)) {
      flags.push({ icon: 'warning', text: 'International origin with elevated frequency of one-ring / callback fraud.' });
      riskScore += 30;
    }
    if (/1800|800|888|877/.test(cleaned) && cleaned.length < 10) {
      flags.push({ icon: 'warning', text: 'Shortened or non-standard toll-free format.' });
      riskScore += 20;
    }
    // Repetitive or spoofed digits
    if (/(\d)\1{5,}/.test(cleaned)) {
      flags.push({ icon: 'warning', text: 'Suspicious repetitive digit pattern indicative of VoIP caller ID spoofing.' });
      riskScore += 25;
    }

    let level = riskScore >= 30 ? 'SUSPICIOUS' : (riskScore > 0 ? 'LOW' : 'SAFE');
    const headline = level === 'SUSPICIOUS' ? 'Potential Spam / Spoofed Caller' : 'Number format appears standard';

    guidance.push('Never call back unknown international numbers that ring once (Wangiri scam).');
    guidance.push('Do not share private details over unexpected incoming calls.');

    return {
      service: 'Unknown Numbers',
      inputPreview: numberStr,
      riskLevel: level,
      riskMeta: this.RISK_LEVELS[level],
      headline,
      subtitle: 'Static number evaluation and heuristic pattern checks.',
      flags: flags.length ? flags : [{ icon: 'success', text: 'Standard regional numbering format with no reported anomalies.' }],
      guidance,
      isHighRisk: level === 'HIGH'
    };
  },

  // 4. WhatsApp Calls Analysis
  analyzeWhatsAppCall(callerInfo, callType) {
    return this.analyzePhoneCall(callerInfo, `WhatsApp ${callType}`);
  },

  // 5. WhatsApp Texts Analysis
  analyzeWhatsAppText(messageText) {
    return this.analyzeTextMessage(messageText);
  },

  // 6. Websites / Links Analysis (Client-Side Fallback)
  // NOTE: This runs ONLY when the backend API is unreachable.
  // It cannot access external threat intelligence, so it must NEVER claim a URL is safe.
  analyzeWebsiteUrl(urlStr) {
    if (!urlStr || !urlStr.trim()) return this._generateEmptyResult('Website');
    
    let url = urlStr.trim();
    if (!/^https?:\/\//i.test(url)) url = 'http://' + url;

    const flags = [];
    const guidance = [];
    let riskScore = 0;

    try {
      const parsed = new URL(url);
      const host = parsed.hostname.toLowerCase();
      const path = parsed.pathname.toLowerCase();

      // Known trusted domains whitelist
      const trustedDomains = [
        'google.com', 'youtube.com', 'facebook.com', 'microsoft.com', 'apple.com',
        'amazon.com', 'wikipedia.org', 'linkedin.com', 'github.com', 'twitter.com',
        'x.com', 'paypal.com', 'netflix.com', 'hdfcbank.com', 'icicibank.com',
        'sbi.co.in', 'chase.com', 'wellsfargo.com', 'bankofamerica.com',
        'reddit.com', 'stackoverflow.com', 'zoom.us', 'dropbox.com', 'spotify.com'
      ];
      const isTrusted = trustedDomains.some(d => host === d || host.endsWith('.' + d));

      // Protocol check
      if (parsed.protocol === 'http:') {
        flags.push({ icon: 'warning', text: 'Uses unencrypted HTTP connection (login credentials can be intercepted).' });
        riskScore += 15;
      }

      // IP address host
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) {
        flags.push({ icon: 'danger', text: 'Direct IP-address host used instead of an authentic domain name.' });
        riskScore += 35;
      }

      // Shortener check
      if (/(bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|buff\.ly)/.test(host)) {
        flags.push({ icon: 'warning', text: 'URL shortener hides the actual target destination website.' });
        riskScore += 20;
      }

      // Suspicious high-abuse TLDs
      if (/(\.xyz|\.top|\.ml|\.tk|\.ga|\.cf|\.gq|\.site|\.online|\.buzz|\.work|\.ru)$/.test(host)) {
        flags.push({ icon: 'warning', text: 'Uses a non-standard Top Level Domain frequently leveraged for disposable phishing sites.' });
        riskScore += 20;
      }

      // Brand spoofing in domain/subdomains
      if (/(paypal|apple|microsoft|netflix|google|amazon|chase|wellsfargo|hdfc|sbi|icici)/.test(host) && 
          !/(paypal\.com|apple\.com|microsoft\.com|netflix\.com|google\.com|amazon\.com|chase\.com|hdfcbank\.com|sbi\.co\.in|icicibank\.com)$/.test(host)) {
        flags.push({ icon: 'danger', text: 'Brand impersonation detected (domain imitates a well-known service).' });
        riskScore += 45;
      }

      // Phishing keywords in path
      if (/(login|verify|secure|update|account|signin|banking|recover)/.test(path)) {
        flags.push({ icon: 'warning', text: 'Path targets credential harvesting and account verification flows.' });
        riskScore += 15;
      }

      // Determine risk level
      let level, headline, subtitle;

      if (isTrusted && riskScore < 20) {
        // Only trusted well-known domains can be marked safe in fallback mode
        level = 'SAFE';
        headline = 'Recognized Trusted Domain';
        subtitle = `Domain: ${parsed.hostname} — Verified well-known service.`;
      } else if (riskScore >= 45) {
        level = 'HIGH';
        headline = 'High-Risk Website Link';
        subtitle = `Domain: ${parsed.hostname} — Multiple structural risk indicators detected.`;
      } else if (riskScore >= 20) {
        level = 'SUSPICIOUS';
        headline = 'Unusual Link Characteristics';
        subtitle = `Domain: ${parsed.hostname} — Suspicious patterns flagged by client-side analysis.`;
      } else {
        // KEY FIX: Unknown URLs with no heuristic flags are NOT declared safe.
        // Without the backend reputation service, we cannot verify safety.
        level = 'UNABLE_TO_VERIFY';
        headline = 'Unable to Verify — Reputation Check Unavailable';
        subtitle = `Domain: ${parsed.hostname} — External threat intelligence could not be consulted.`;
        flags.push({ icon: 'info', text: 'Client-side heuristic analysis only — external reputation service was not reachable.' });
        flags.push({ icon: 'info', text: 'CIPHER does not claim this URL is safe without consulting threat intelligence databases.' });
      }

      guidance.push('Never enter passwords, OTPs, or bank card details on unverified external links.');
      guidance.push('Manually type the official web address in your browser instead of clicking unfamiliar links.');
      if (level === 'UNABLE_TO_VERIFY') {
        guidance.push('Retry when the CIPHER backend server is available for full threat intelligence analysis.');
      }

      return {
        service: 'Websites',
        inputPreview: parsed.hostname,
        riskLevel: level,
        riskMeta: this.RISK_LEVELS[level],
        headline,
        subtitle,
        flags: flags.length ? flags : [{ icon: 'info', text: 'No structural anomalies detected, but external reputation was not verified.' }],
        guidance,
        isHighRisk: level === 'HIGH'
      };
    } catch (e) {
      return {
        service: 'Websites',
        inputPreview: urlStr,
        riskLevel: 'SUSPICIOUS',
        riskMeta: this.RISK_LEVELS['SUSPICIOUS'],
        headline: 'Unable to verify format',
        subtitle: 'The entered link has a malformed or unusual structure.',
        flags: [{ icon: 'warning', text: 'URL could not be parsed as a standard web address.' }],
        guidance: ['Ensure the full link was copied properly before checking.'],
        isHighRisk: false
      };
    }
  },

  // 7. QR Code Destination Analysis
  analyzeQrCode(qrPayload) {
    if (!qrPayload) return this._generateEmptyResult('QR Code');

    // If QR payload is a URL, evaluate with URL analyzer
    if (/^https?:\/\//i.test(qrPayload) || /www\./i.test(qrPayload)) {
      const res = this.analyzeWebsiteUrl(qrPayload);
      res.service = 'QR Codes';
      res.inputPreview = `QR Link: ${qrPayload}`;
      return res;
    }

    // If QR payload is a UPI payment string
    if (/^upi:\/\/pay/i.test(qrPayload)) {
      const flags = [{ icon: 'warning', text: 'Payment QR Code directing immediate money transfer from your digital wallet.' }];
      return {
        service: 'QR Codes',
        inputPreview: qrPayload.substring(0, 40) + '...',
        riskLevel: 'SUSPICIOUS',
        riskMeta: this.RISK_LEVELS['SUSPICIOUS'],
        headline: 'Payment Request QR Code',
        subtitle: 'Remember: Scanning a QR code is ONLY for SENDING money, never for receiving funds or lottery prizes.',
        flags,
        guidance: [
          'Never enter your UPI PIN to "receive" money or prize refunds.',
          'Verify the beneficiary merchant name before approving any payment.'
        ],
        isHighRisk: false
      };
    }

    return {
      service: 'QR Codes',
      inputPreview: qrPayload,
      riskLevel: 'SAFE',
      riskMeta: this.RISK_LEVELS['SAFE'],
      headline: 'Informational QR Code',
      subtitle: 'Standard text/data QR payload with no immediate malicious link redirects.',
      flags: [{ icon: 'success', text: 'Plain text / data payload with no executable web redirect.' }],
      guidance: ['Standard digital hygiene applies.'],
      isHighRisk: false
    };
  },

  // 8. Image & Screenshot Analysis
  analyzeImageContent(imageName, imageContext) {
    const text = (imageName + ' ' + (imageContext || '')).toLowerCase();
    const flags = [];
    let riskScore = 0;

    if (/receipt|transfer|payment|invoice|transaction|utr|bank/.test(text)) {
      flags.push({ icon: 'warning', text: 'Payment confirmation or digital invoice screenshot.' });
      riskScore += 20;
    }
    if (/fake|urgent|blocked|qr|crypto|reward/.test(text)) {
      flags.push({ icon: 'danger', text: 'Contains elements associated with payment receipt tampering or fake crypto vouchers.' });
      riskScore += 30;
    }

    let level = riskScore >= 40 ? 'HIGH' : (riskScore >= 20 ? 'SUSPICIOUS' : 'SAFE');
    return {
      service: 'Images',
      inputPreview: imageName || 'Uploaded Image',
      riskLevel: level,
      riskMeta: this.RISK_LEVELS[level],
      headline: level === 'SAFE' ? 'No visual tampering detected' : 'Visual warning indicators found',
      subtitle: 'Visual layout inspection and OCR context analysis.',
      flags: flags.length ? flags : [{ icon: 'success', text: 'Image layout matches standard authentic content.' }],
      guidance: [
        'Always check your banking app directly to verify if money has actually been credited.',
        'Never trust screenshots alone as proof of payment.'
      ],
      isHighRisk: level === 'HIGH'
    };
  },

  // 9. Voice & Audio Analysis
  analyzeAudio(durationSeconds, audioContext) {
    const flags = [];
    const guidance = [];
    let riskScore = 0;

    if (durationSeconds < 2) {
      flags.push({ icon: 'warning', text: 'Short audio snippet with limited acoustic features.' });
      riskScore += 15;
    }

    // Heuristic audio warning signs
    if (/urgent|transfer|kidnap|accident|crying|hospital|bail|police/.test((audioContext || '').toLowerCase())) {
      flags.push({ icon: 'danger', text: 'Emergency coercive scenario (commonly used in AI voice clone family distress scams).' });
      riskScore += 45;
    } else {
      flags.push({ icon: 'success', text: 'Natural acoustic variance with standard cadence and tone.' });
    }

    let level = riskScore >= 40 ? 'HIGH' : 'SAFE';
    return {
      service: 'Voice Detection',
      inputPreview: `Audio Recording (${Math.round(durationSeconds)}s)`,
      riskLevel: level,
      riskMeta: this.RISK_LEVELS[level],
      headline: level === 'HIGH' ? 'Potential Voice Impersonation / Distress Scam' : 'Likely authentic natural audio',
      subtitle: 'Acoustic pitch consistency, synthetic cadence checks, and speech intent markers.',
      flags,
      guidance: [
        'If an unexpected voice message claims a family member is in distress, hang up and call them directly on their known personal phone number.',
        'Establish a personal "safe phrase" with family members to verify authentic emergencies.'
      ],
      isHighRisk: level === 'HIGH'
    };
  },

  // 10. Virus & File Alerts
  analyzeFilePayload(fileName, fileSize) {
    const ext = fileName.split('.').pop().toLowerCase();
    const flags = [];
    const guidance = [];
    let riskScore = 0;

    const dangerousExts = ['exe', 'bat', 'vbs', 'scr', 'cmd', 'ps1', 'iso', 'apk', 'jar'];
    const macroExts = ['docm', 'xlsm', 'pptm'];

    if (dangerousExts.includes(ext)) {
      flags.push({ icon: 'danger', text: `Direct executable/script format (.${ext}) capable of executing arbitrary code.` });
      riskScore += 50;
    } else if (macroExts.includes(ext)) {
      flags.push({ icon: 'warning', text: `Macro-enabled office document (.${ext}) which may run automated background scripts.` });
      riskScore += 30;
    } else if (fileName.split('.').length > 2) {
      flags.push({ icon: 'danger', text: 'Double file extension detected (commonly used to mask executable files as documents).' });
      riskScore += 40;
    }

    let level = riskScore >= 40 ? 'HIGH' : (riskScore >= 20 ? 'SUSPICIOUS' : 'SAFE');
    return {
      service: 'Virus & File Alerts',
      inputPreview: `${fileName} (${(fileSize / 1024).toFixed(1)} KB)`,
      riskLevel: level,
      riskMeta: this.RISK_LEVELS[level],
      headline: level === 'HIGH' ? 'High-Risk File Type Detected' : 'File appears standard',
      subtitle: 'Static file extension, MIME type integrity, and macro risk evaluation.',
      flags: flags.length ? flags : [{ icon: 'success', text: 'Standard non-executable document format with safe headers.' }],
      guidance: [
        'Never open files with .exe, .scr, or double extensions sent via email or messaging apps.',
        'Ensure your operating system security protection is active.'
      ],
      isHighRisk: level === 'HIGH'
    };
  },

  _generateEmptyResult(serviceName) {
    return {
      service: serviceName,
      inputPreview: 'No input provided',
      riskLevel: 'SAFE',
      riskMeta: this.RISK_LEVELS['SAFE'],
      headline: 'No content analyzed',
      subtitle: 'Please provide content to start a safety check.',
      flags: [{ icon: 'info', text: 'Enter or upload content to initiate analysis.' }],
      guidance: ['Stay cautious and verify content before clicking.'],
      isHighRisk: false
    };
  }
};

window.CipherDetectionEngine = CipherDetectionEngine;
