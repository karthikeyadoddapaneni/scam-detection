/**
 * CIPHER Brand Logo Engine
 * Geometric C-Shield combining: Shield + Letter C + Digital Encryption Circuit
 */

const CipherLogo = {
  // SVG Path Definitions for the Geometric C-Shield
  getShieldSvg(color = '#2563EB', accentColor = '#60A5FA', size = 48) {
    return `
      <svg width="${size}" height="${size}" viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg" class="cipher-logo-svg">
        <defs>
          <linearGradient id="cShieldGrad_${size}" x1="15" y1="10" x2="85" y2="90" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="${color}" />
            <stop offset="100%" stop-color="${color === '#FFFFFF' ? '#E2E8F0' : '#1D4ED8'}" />
          </linearGradient>
          <linearGradient id="circuitGrad_${size}" x1="30" y1="30" x2="70" y2="70" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="${accentColor}" />
            <stop offset="100%" stop-color="${color}" />
          </linearGradient>
          <filter id="glow_${size}" x="-10%" y="-10%" width="120%" height="120%">
            <feDropShadow dx="0" dy="4" stdDeviation="6" flood-color="${color}" flood-opacity="0.25"/>
          </filter>
        </defs>

        <!-- Outer Geometric C-Shield Body -->
        <path d="M50 10 
                 C68 10 82 18 84 32
                 L70 32
                 C68 24 58 20 50 20
                 C33 20 22 33 22 50
                 C22 67 33 80 50 80
                 C58 80 68 76 70 68
                 L84 68
                 C82 82 68 90 50 90
                 C26 90 10 72 10 50
                 C10 28 26 10 50 10 Z" 
              fill="url(#cShieldGrad_${size})" filter="url(#glow_${size})" />

        <!-- Inner Protective Verification Core (Hex-Cipher Node) -->
        <path d="M54 36 L66 36 L72 44 L72 56 L66 64 L54 64" 
              stroke="${accentColor}" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round" />
        
        <!-- Central Digital Verification Node -->
        <circle cx="54" cy="50" r="4.5" fill="${accentColor}" />
        <path d="M54 50 L64 50" stroke="${accentColor}" stroke-width="3" stroke-linecap="round"/>

        <!-- Top & Bottom Shield Angle Accents -->
        <circle cx="84" cy="32" r="3" fill="${accentColor}" />
        <circle cx="84" cy="68" r="3" fill="${accentColor}" />
      </svg>
    `;
  },

  // Full Logo: Symbol + Brand Typography
  getFullLogo(variant = 'blue-on-white', size = 38) {
    const isWhiteBg = variant === 'blue-on-white' || variant === 'default';
    const isWhiteOnBlue = variant === 'white-on-blue';
    const isMono = variant === 'mono';

    let primaryColor = '#2563EB';
    let accentColor = '#60A5FA';
    let textColor = '#0F172A';
    let taglineColor = '#64748B';

    if (isWhiteOnBlue) {
      primaryColor = '#FFFFFF';
      accentColor = '#93C5FD';
      textColor = '#FFFFFF';
      taglineColor = '#BFDBFE';
    } else if (isMono) {
      primaryColor = '#0F172A';
      accentColor = '#64748B';
      textColor = '#0F172A';
      taglineColor = '#64748B';
    }

    const svgIcon = this.getShieldSvg(primaryColor, accentColor, size);

    return `
      <div class="cipher-full-logo ${variant}" style="display: flex; align-items: center; gap: 12px; text-decoration: none;">
        <div class="cipher-logo-icon-wrap" style="flex-shrink: 0; display: flex; align-items: center; justify-content: center;">
          ${svgIcon}
        </div>
        <div class="cipher-logo-text-wrap" style="display: flex; flex-direction: column; line-height: 1.1;">
          <span style="font-family: 'Plus Jakarta Sans', -apple-system, sans-serif; font-size: ${size * 0.58}px; font-weight: 800; letter-spacing: 0.06em; color: ${textColor};">CIPHER</span>
          <span style="font-family: 'Plus Jakarta Sans', -apple-system, sans-serif; font-size: ${Math.max(10, size * 0.28)}px; font-weight: 500; letter-spacing: 0.02em; color: ${taglineColor};">Click with confidence.</span>
        </div>
      </div>
    `;
  },

  // App Icon: Symbol within Rounded Squircle
  getAppIcon(size = 72, bg = 'white') {
    const isBlueBg = bg === 'blue';
    const bgColor = isBlueBg ? 'linear-gradient(135deg, #2563EB 0%, #1D4ED8 100%)' : '#FFFFFF';
    const borderColor = isBlueBg ? 'transparent' : '#E2E8F0';
    const iconColor = isBlueBg ? '#FFFFFF' : '#2563EB';
    const accentColor = isBlueBg ? '#93C5FD' : '#60A5FA';
    const shadow = isBlueBg 
      ? '0 10px 25px -5px rgba(37, 99, 235, 0.4), 0 8px 10px -6px rgba(37, 99, 235, 0.2)' 
      : '0 10px 25px -5px rgba(15, 23, 42, 0.08), 0 4px 6px -4px rgba(15, 23, 42, 0.04)';

    return `
      <div class="cipher-app-icon" style="
        width: ${size}px; 
        height: ${size}px; 
        border-radius: ${size * 0.24}px; 
        background: ${bgColor}; 
        border: 1px solid ${borderColor}; 
        box-shadow: ${shadow}; 
        display: flex; 
        align-items: center; 
        justify-content: center;
        position: relative;
        overflow: hidden;
      ">
        ${this.getShieldSvg(iconColor, accentColor, size * 0.62)}
      </div>
    `;
  },

  renderAllVariantsToContainer(containerId) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = `
      <div style="display: flex; flex-direction: column; gap: 20px;">
        <div>${this.getFullLogo('blue-on-white', 44)}</div>
        <div style="background: #1E293B; padding: 16px; border-radius: 12px;">${this.getFullLogo('white-on-blue', 44)}</div>
        <div style="display: flex; gap: 16px; align-items: center;">
          ${this.getAppIcon(64, 'white')}
          ${this.getAppIcon(64, 'blue')}
        </div>
      </div>
    `;
  }
};

window.CipherLogo = CipherLogo;
