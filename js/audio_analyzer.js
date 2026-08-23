/**
 * CIPHER Audio & Voice Threat Analyzer
 * Live microphone waveform visualizer (Web Audio API) + acoustic inspection
 */

const CipherAudioAnalyzer = {
  audioContext: null,
  analyser: null,
  dataArray: null,
  animationId: null,
  isRecording: false,
  startTime: 0,

  async startRecording(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return false;
    const ctx = canvas.getContext('2d');

    try {
      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        this.audioContext = new (window.AudioContext || window.webkitAudioContext)();
        this.analyser = this.audioContext.createAnalyser();
        const source = this.audioContext.createMediaStreamSource(stream);
        source.connect(this.analyser);
        this.analyser.fftSize = 256;
        const bufferLength = this.analyser.frequencyBinCount;
        this.dataArray = new Uint8Array(bufferLength);
        this.isRecording = true;
        this.startTime = Date.now();
        this._drawWaveform(canvas, ctx);
        return true;
      }
    } catch (e) {
      console.warn('Microphone access denied or simulated fallback used:', e);
      // Simulated animated waveform if microphone is not permitted in browser sandbox
      this.isRecording = true;
      this.startTime = Date.now();
      this._drawSimulatedWaveform(canvas, ctx);
      return true;
    }
    return false;
  },

  stopRecording() {
    this.isRecording = false;
    if (this.animationId) {
      cancelAnimationFrame(this.animationId);
      this.animationId = null;
    }
    const duration = (Date.now() - this.startTime) / 1000;
    return duration;
  },

  _drawWaveform(canvas, ctx) {
    if (!this.isRecording) return;
    this.animationId = requestAnimationFrame(() => this._drawWaveform(canvas, ctx));

    this.analyser.getByteFrequencyData(this.dataArray);
    ctx.fillStyle = '#F8FAFC';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const barWidth = (canvas.width / this.dataArray.length) * 2.5;
    let x = 0;

    for (let i = 0; i < this.dataArray.length; i++) {
      const barHeight = (this.dataArray[i] / 255) * canvas.height * 0.85;
      ctx.fillStyle = '#2563EB';
      ctx.fillRect(x, canvas.height - barHeight, barWidth - 1, barHeight);
      x += barWidth;
    }
  },

  _drawSimulatedWaveform(canvas, ctx) {
    if (!this.isRecording) return;
    this.animationId = requestAnimationFrame(() => this._drawSimulatedWaveform(canvas, ctx));

    ctx.fillStyle = '#F8FAFC';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const bars = 32;
    const barWidth = canvas.width / bars;
    const time = Date.now() * 0.005;

    for (let i = 0; i < bars; i++) {
      const noise = Math.sin(time + i * 0.3) * 0.5 + 0.5;
      const barHeight = Math.max(8, noise * canvas.height * 0.8);
      ctx.fillStyle = '#2563EB';
      ctx.fillRect(i * barWidth + 2, (canvas.height - barHeight) / 2, barWidth - 3, barHeight);
    }
  }
};

window.CipherAudioAnalyzer = CipherAudioAnalyzer;
