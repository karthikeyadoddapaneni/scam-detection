/**
 * CIPHER Mobile Application Controller & State Engine
 * Handles navigation, onboarding, detection routing, history, alerts, and accessibility.
 */

const CipherApp = {
  currentScreen: 'screen-splash',
  currentTab: 'home',
  onboardingStep: 1,
  historyData: [],
  alertsData: [],
  lastResult: null,

  init() {
    this._loadStorage();
    this._bindEvents();
    this._initAccessibility();
    this._startSplashTimer();
  },

  // 1. Splash & Onboarding Transition
  _startSplashTimer() {
    this.splashTimer = setTimeout(() => {
      this.completeSplash();
    }, 2500);
  },

  completeSplash(e) {
    if (e && typeof e.stopPropagation === 'function') {
      e.stopPropagation();
    }
    if (this.splashTimer) {
      clearTimeout(this.splashTimer);
      this.splashTimer = null;
    }
    const hasSeenOnboarding = localStorage.getItem('cipher_onboarding_done');
    if (hasSeenOnboarding) {
      this.navigateTo('screen-home');
    } else {
      this.navigateTo('screen-onboarding');
    }
  },

  nextOnboarding() {
    this.onboardingStep++;
    if (this.onboardingStep > 3) {
      this.completeOnboarding();
    } else {
      this._updateOnboardingView();
    }
  },

  completeOnboarding() {
    localStorage.setItem('cipher_onboarding_done', 'true');
    this.navigateTo('screen-home');
  },

  _updateOnboardingView() {
    document.querySelectorAll('.onboarding-slide').forEach((slide, idx) => {
      slide.classList.toggle('active', idx + 1 === this.onboardingStep);
    });
    document.querySelectorAll('.onboarding-dot').forEach((dot, idx) => {
      dot.classList.toggle('active', idx + 1 === this.onboardingStep);
    });
  },

  // 2. Navigation & Screen Routing
  navigateTo(screenId) {
    document.querySelectorAll('.cipher-screen').forEach(el => {
      el.classList.remove('active');
    });

    const target = document.getElementById(screenId);
    if (target) {
      target.classList.add('active');
      this.currentScreen = screenId;
    }

    // Scroll to top of app container
    const container = document.querySelector('.cipher-app-container');
    if (container) container.scrollTop = 0;

    // Show/hide bottom navigation bar on sub-screens
    const bottomNav = document.querySelector('.cipher-bottom-nav');
    const isRootScreen = ['screen-home', 'screen-detect', 'screen-alerts', 'screen-history', 'screen-profile'].includes(screenId);
    if (bottomNav) {
      bottomNav.style.display = isRootScreen ? 'flex' : 'none';
    }
  },

  switchTab(tabName) {
    this.currentTab = tabName;
    document.querySelectorAll('.nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });

    const tabScreenMap = {
      'home': 'screen-home',
      'detect': 'screen-detect',
      'alerts': 'screen-alerts',
      'history': 'screen-history',
      'profile': 'screen-profile'
    };

    if (tabScreenMap[tabName]) {
      this.navigateTo(tabScreenMap[tabName]);
      if (tabName === 'history') this.renderHistory();
      if (tabName === 'alerts') this.renderAlerts();
    }
  },

  // 3. Quick Check Bottom Sheet
  openQuickCheckSheet() {
    const overlay = document.getElementById('quick-check-overlay');
    if (overlay) overlay.classList.add('open');
  },

  closeQuickCheckSheet() {
    const overlay = document.getElementById('quick-check-overlay');
    if (overlay) overlay.classList.remove('open');
  },

  // 4. Detection Module Execution
  openDetector(detectorKey) {
    this.closeQuickCheckSheet();
    const detectorScreenMap = {
      'messages': 'screen-tool-messages',
      'phone_calls': 'screen-tool-phone-calls',
      'unknown_numbers': 'screen-tool-unknown-numbers',
      'whatsapp_calls': 'screen-tool-whatsapp-calls',
      'whatsapp_texts': 'screen-tool-whatsapp-texts',
      'websites': 'screen-tool-websites',
      'qr_codes': 'screen-tool-qr-codes',
      'images': 'screen-tool-images',
      'voice': 'screen-tool-voice',
      'virus_files': 'screen-tool-virus-files'
    };

    const targetScreen = detectorScreenMap[detectorKey] || 'screen-tool-messages';
    this.navigateTo(targetScreen);

    // Initialize specific detectors if needed
    if (detectorKey === 'qr_codes') {
      window.CipherQRScanner.startCamera('qr-video-feed', (qrLink) => {
        this.runQrCheck(qrLink);
      });
    }
  },

  // Run Check Methods
  async runMessageCheck(text) {
    const btn = document.querySelector('#screen-tool-messages .btn-primary');
    if (btn) btn.innerText = 'Analyzing message...';
    const result = await window.CipherDetectionEngine.analyzeTextMessageAsync(text);
    if (btn) btn.innerText = 'Check message';
    this.displayResult(result);
  },

  async runEmailCheck(subject, body, sender) {
    const btn = document.querySelector('#screen-tool-emails .btn-primary');
    if (btn) btn.innerText = 'Checking email...';
    const result = await window.CipherDetectionEngine.analyzeEmailAsync(subject, body, sender);
    if (btn) btn.innerText = 'Check Email';
    this.displayResult(result);
  },

  runPhoneCallCheck(claim, notes) {
    const result = window.CipherDetectionEngine.analyzePhoneCall(claim, notes);
    this.displayResult(result);
  },

  async runNumberCheck(number) {
    const btn = document.querySelector('#screen-tool-unknown-numbers .btn-primary');
    if (btn) btn.innerText = 'Checking number...';
    const result = await window.CipherDetectionEngine.analyzePhoneNumberAsync(number);
    if (btn) btn.innerText = 'Check number';
    this.displayResult(result);
  },

  async runWebsiteCheck(url) {
    const btn = document.querySelector('#screen-tool-websites .btn-primary');
    if (btn) btn.innerText = 'Checking website...';
    const result = await window.CipherDetectionEngine.analyzeWebsiteUrlAsync(url);
    if (btn) btn.innerText = 'Check website';
    this.displayResult(result);
  },

  async runQrCheck(qrPayload) {
    window.CipherQRScanner.stopCamera();
    const btn = document.querySelector('#screen-tool-qr-codes .btn-primary');
    if (btn) btn.innerText = 'Reading QR code...';
    const result = await window.CipherDetectionEngine.analyzeQrCodeAsync(qrPayload);
    if (btn) btn.innerText = 'Scan QR code';
    this.displayResult(result);
  },

  runImageCheck(imageName, context) {
    const result = window.CipherDetectionEngine.analyzeImageContent(imageName, context);
    this.displayResult(result);
  },

  runVoiceCheck(duration, context) {
    const result = window.CipherDetectionEngine.analyzeAudio(duration, context);
    this.displayResult(result);
  },

  runFileCheck(fileName, fileSize) {
    const result = window.CipherDetectionEngine.analyzeFilePayload(fileName, fileSize);
    this.displayResult(result);
  },

  // 5. Result Display Screen
  displayResult(result) {
    this.lastResult = result;
    this._saveToHistory(result);

    // Update Result UI Elements
    const badgeWrap = document.getElementById('result-badge-container');
    if (badgeWrap) {
      badgeWrap.innerHTML = `
        <div class="risk-level-tag ${result.riskMeta.badgeClass}">
          ${result.riskMeta.icon} ${result.riskMeta.label}
        </div>
      `;
    }

    document.getElementById('result-headline').innerText = result.headline;
    document.getElementById('result-subtitle').innerText = result.subtitle;

    // Render Reasons / Flags
    const flagsList = document.getElementById('result-flags-list');
    if (flagsList) {
      flagsList.innerHTML = result.flags.map(f => `
        <li class="reason-item">
          <span class="reason-icon ${f.icon}">●</span>
          <span>${f.text}</span>
        </li>
      `).join('');
    }

    // Render Action Guidance
    const guidanceList = document.getElementById('result-guidance-list');
    if (guidanceList) {
      guidanceList.innerHTML = result.guidance.map(g => `
        <p style="margin-bottom: 8px; font-size: 13.5px; color: #1E293B;">• ${g}</p>
      `).join('');
    }

    // Show/hide Emergency Guidance for High Risk
    const emergencyBox = document.getElementById('result-emergency-guidance');
    if (emergencyBox) {
      emergencyBox.style.display = result.isHighRisk ? 'block' : 'none';
    }

    this.navigateTo('screen-results');
  },

  // 6. History & Alerts Storage
  _loadStorage() {
    try {
      const savedHistory = localStorage.getItem('cipher_history');
      this.historyData = savedHistory ? JSON.parse(savedHistory) : [
        { id: 1, service: 'Websites', inputPreview: 'amazon-orders-verify.xyz', riskLevel: 'HIGH', time: '10 min ago' },
        { id: 2, service: 'Unknown Numbers', inputPreview: '+91 98210 44812', riskLevel: 'SUSPICIOUS', time: 'Yesterday' },
        { id: 3, service: 'Text Messages', inputPreview: 'Meeting rescheduled to 4 PM today.', riskLevel: 'SAFE', time: '2 days ago' }
      ];

      const savedAlerts = localStorage.getItem('cipher_alerts');
      this.alertsData = savedAlerts ? JSON.parse(savedAlerts) : [
        { id: 101, title: 'High-risk website check', desc: 'A link you checked contained active credential phishing indicators.', type: 'HIGH', time: '10 min ago' },
        { id: 102, title: 'Spam pattern notification', desc: 'Elevated international callback scam calls reported in your region.', type: 'SUSPICIOUS', time: '1 hour ago' },
        { id: 103, title: 'CIPHER Security Update', desc: 'Protection rules updated with latest scam taxonomy.', type: 'UPDATE', time: 'Yesterday' }
      ];
    } catch (e) {
      this.historyData = [];
      this.alertsData = [];
    }
  },

  _saveToHistory(result) {
    const newEntry = {
      id: Date.now(),
      service: result.service,
      inputPreview: result.inputPreview,
      riskLevel: result.riskLevel,
      time: 'Just now'
    };
    this.historyData.unshift(newEntry);
    if (this.historyData.length > 50) this.historyData.pop();
    localStorage.setItem('cipher_history', JSON.stringify(this.historyData));

    // If high risk, add to alerts
    if (result.isHighRisk) {
      this.alertsData.unshift({
        id: Date.now(),
        title: `High-risk ${result.service.toLowerCase()} detected`,
        desc: result.subtitle,
        type: 'HIGH',
        time: 'Just now'
      });
      localStorage.setItem('cipher_alerts', JSON.stringify(this.alertsData));
    }
  },

  async clearHistory() {
    this.historyData = [];
    localStorage.removeItem('cipher_history');
    try {
      await fetch('/api/history', { method: 'DELETE' });
    } catch (e) {
      console.warn('History API clear error:', e);
    }
    this.renderHistory();
  },

  renderHistory() {
    const list = document.getElementById('history-activity-list');
    if (!list) return;

    if (this.historyData.length === 0) {
      list.innerHTML = `
        <div style="text-align: center; padding: 40px 20px; color: #64748B;">
          <p style="font-size: 24px; margin-bottom: 8px;">📂</p>
          <p style="font-weight: 700; color: #0F172A;">No activity yet</p>
          <p style="font-size: 13px;">Your recent safety checks will appear here.</p>
        </div>
      `;
      return;
    }

    list.innerHTML = this.historyData.map(item => {
      const badgeClass = item.riskLevel === 'HIGH' ? 'high-risk' : (item.riskLevel === 'SUSPICIOUS' ? 'suspicious' : 'safe');
      const badgeText = item.riskLevel === 'HIGH' ? '🔴 High Risk' : (item.riskLevel === 'SUSPICIOUS' ? '⚠️ Suspicious' : '✓ Safe');
      return `
        <div class="activity-item">
          <div>
            <div style="font-weight: 700; font-size: 14px; color: #0F172A;">${item.service}</div>
            <div style="font-size: 12px; color: #64748B; margin-top: 2px;">${item.inputPreview}</div>
            <div style="font-size: 11px; color: #94A3B8; margin-top: 4px;">${item.time}</div>
          </div>
          <div class="risk-level-tag ${badgeClass}" style="padding: 4px 10px; font-size: 11px; margin-bottom: 0;">
            ${badgeText}
          </div>
        </div>
      `;
    }).join('');
  },

  renderAlerts(filter = 'ALL') {
    const list = document.getElementById('alerts-activity-list');
    if (!list) return;

    let filtered = this.alertsData;
    if (filter === 'HIGH') filtered = this.alertsData.filter(a => a.type === 'HIGH');
    if (filter === 'SUSPICIOUS') filtered = this.alertsData.filter(a => a.type === 'SUSPICIOUS');
    if (filter === 'UPDATE') filtered = this.alertsData.filter(a => a.type === 'UPDATE');

    if (filtered.length === 0) {
      list.innerHTML = `
        <div style="text-align: center; padding: 40px 20px; color: #64748B;">
          <p style="font-size: 24px; margin-bottom: 8px;">🔔</p>
          <p style="font-weight: 700; color: #0F172A;">No alerts in this view</p>
          <p style="font-size: 13px;">You're up to date with no immediate threats.</p>
        </div>
      `;
      return;
    }

    list.innerHTML = filtered.map(a => `
      <div class="activity-item">
        <div>
          <div style="font-weight: 700; font-size: 14px; color: #0F172A;">${a.title}</div>
          <div style="font-size: 12.5px; color: #64748B; margin-top: 2px; line-height: 1.4;">${a.desc}</div>
          <div style="font-size: 11px; color: #94A3B8; margin-top: 4px;">${a.time}</div>
        </div>
      </div>
    `).join('');
  },

  // 7. Accessibility Options
  _initAccessibility() {
    const textSize = localStorage.getItem('cipher_text_size') || 'standard';
    const highContrast = localStorage.getItem('cipher_high_contrast') === 'true';
    const simplified = localStorage.getItem('cipher_simplified') === 'true';

    document.documentElement.setAttribute('data-text-size', textSize);
    document.documentElement.setAttribute('data-high-contrast', highContrast);
    document.documentElement.setAttribute('data-simplified', simplified);

    const hcCheckbox = document.getElementById('toggle-high-contrast');
    if (hcCheckbox) hcCheckbox.checked = highContrast;

    const smCheckbox = document.getElementById('toggle-simplified-mode');
    if (smCheckbox) smCheckbox.checked = simplified;

    const tsSelect = document.getElementById('select-text-size');
    if (tsSelect) tsSelect.value = textSize;
  },

  setTextSize(size) {
    document.documentElement.setAttribute('data-text-size', size);
    localStorage.setItem('cipher_text_size', size);
  },

  toggleHighContrast(enabled) {
    document.documentElement.setAttribute('data-high-contrast', enabled);
    localStorage.setItem('cipher_high_contrast', enabled);
  },

  toggleSimplifiedMode(enabled) {
    document.documentElement.setAttribute('data-simplified', enabled);
    localStorage.setItem('cipher_simplified', enabled);
  },

  toggleViewportFrame() {
    const shell = document.querySelector('.cipher-viewport-shell');
    if (shell) shell.classList.toggle('fullscreen-mode');
  },

  // 8. Event Bindings
  _bindEvents() {
    // Bottom nav tabs
    document.querySelectorAll('.nav-item').forEach(item => {
      item.addEventListener('click', (e) => {
        const tab = item.dataset.tab;
        if (tab) this.switchTab(tab);
      });
    });

    // Close bottom sheet on background click
    const overlay = document.getElementById('quick-check-overlay');
    if (overlay) {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) this.closeQuickCheckSheet();
      });
    }
  }
};

window.CipherApp = CipherApp;
document.addEventListener('DOMContentLoaded', () => {
  CipherApp.init();
});
