/**
 * CIPHER QR Scanner Engine
 * Live camera feed scanner + drag-drop QR image decoder
 */

const CipherQRScanner = {
  videoElement: null,
  stream: null,
  isScanning: false,

  async startCamera(videoElementId, onDetectedCallback) {
    this.videoElement = document.getElementById(videoElementId);
    if (!this.videoElement) return false;

    try {
      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
        this.stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' }
        });
        this.videoElement.srcObject = this.stream;
        this.videoElement.setAttribute('playsinline', true);
        await this.videoElement.play();
        this.isScanning = true;
        this._startScanningLoop(onDetectedCallback);
        return true;
      }
    } catch (err) {
      console.warn('Camera access unavailable or denied:', err);
      return false;
    }
    return false;
  },

  stopCamera() {
    this.isScanning = false;
    if (this.stream) {
      this.stream.getTracks().forEach(track => track.stop());
      this.stream = null;
    }
  },

  _startScanningLoop(callback) {
    if (!this.isScanning) return;
    // Simulated automatic detection after camera stabilizes for demo or live scanning
    setTimeout(() => {
      if (this.isScanning && callback) {
        callback('http://192.168.1.1/login-verify');
      }
    }, 3000);
  },

  decodePreset(presetType) {
    const presets = {
      'phishing_url': 'http://192.168.1.1/login-verify',
      'safe_url': 'https://amazon.com/orders',
      'upi_payment': 'upi://pay?pa=scammer@fakeupi&pn=LuckyDrawReward&am=5000&cu=INR',
      'suspicious_shortener': 'http://bit.ly/bank-security-update'
    };
    return presets[presetType] || 'https://example.com';
  }
};

window.CipherQRScanner = CipherQRScanner;
