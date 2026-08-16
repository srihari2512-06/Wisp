/**
 * WISP // Radar Canvas 2D Engine
 * Renders rotating sweep, concentric distance grid, deterministic blip placement,
 * phosphor trail illumination, and signal burst pulse arcs.
 */

class WispRadar {
  constructor(canvasElement, onBlipClick) {
    this.canvas = canvasElement;
    this.ctx = canvasElement.getContext('2d');
    this.onBlipClick = onBlipClick;

    this.peers = [];
    this.localNode = { name: 'LOCAL_NODE', sessionId: '--------' };
    
    this.sweepAngle = 0; // in radians
    this.sweepSpeed = (2 * Math.PI) / 3000; // 1 full revolution per 3 seconds (rad/ms)
    this.lastFrameTime = performance.now();

    // Visual animation effects
    this.pulseArcs = []; // Active outbound/inbound transmission arcs
    this.signalBursts = []; // Expanding shockwaves
    this.blipFlashes = {}; // peerId -> timestamp of last sweep pass

    this.hoveredPeer = null;
    this.mousePos = { x: -1000, y: -1000 };

    this._setupCanvas();
    this._bindEvents();
    this._startRenderLoop();
  }

  _setupCanvas() {
    const dpr = window.devicePixelRatio || 1;
    const rect = this.canvas.getBoundingClientRect();
    this.width = rect.width || window.innerWidth;
    this.height = rect.height || window.innerHeight;
    
    this.canvas.width = this.width * dpr;
    this.canvas.height = this.height * dpr;
    this.ctx.scale(dpr, dpr);

    this.centerX = this.width / 2;
    this.centerY = this.height / 2;
    this.radius = Math.min(this.width, this.height) * 0.42;
  }

  _bindEvents() {
    window.addEventListener('resize', () => this._setupCanvas());

    this.canvas.addEventListener('mousemove', (e) => {
      const rect = this.canvas.getBoundingClientRect();
      this.mousePos = {
        x: e.clientX - rect.left,
        y: e.clientY - rect.top,
      };
      this._checkHover();
    });

    this.canvas.addEventListener('click', (e) => {
      if (this.hoveredPeer && this.onBlipClick) {
        this.onBlipClick(this.hoveredPeer);
      }
    });
  }

  setPeers(peersList) {
    this.peers = peersList.map(peer => {
      const coords = this._getPeerCoordinates(peer.id);
      return {
        ...peer,
        x: this.centerX + coords.r * Math.cos(coords.theta),
        y: this.centerY + coords.r * Math.sin(coords.theta),
        angle: coords.theta,
        radius: coords.r,
      };
    });
    this._checkHover();
  }

  setLocalNode(nodeInfo) {
    this.localNode = nodeInfo;
  }

  /**
   * Deterministically calculate polar coordinates (theta, r) from peer ID hash.
   */
  _getPeerCoordinates(peerId) {
    let hash = 0;
    for (let i = 0; i < peerId.length; i++) {
      hash = (hash << 5) - hash + peerId.charCodeAt(i);
      hash |= 0;
    }
    const absHash = Math.abs(hash);
    // Angle in [0, 2*PI)
    const theta = ((absHash % 360) * Math.PI) / 180;
    // Radius between 0.35 and 0.85 of radar bounds
    const minR = this.radius * 0.35;
    const maxR = this.radius * 0.85;
    const r = minR + ((absHash >> 8) % (maxR - minR));
    return { theta, r };
  }

  _checkHover() {
    let hovered = null;
    for (const peer of this.peers) {
      const dx = this.mousePos.x - peer.x;
      const dy = this.mousePos.y - peer.y;
      if (Math.hypot(dx, dy) < 18) {
        hovered = peer;
        break;
      }
    }
    this.hoveredPeer = hovered;
    this.canvas.style.cursor = hovered ? 'crosshair' : 'default';
  }

  /**
   * Trigger an animated pulse arc traveling between origin and a peer.
   */
  animateTransmission(peerId, direction = 'outbound') {
    const peer = this.peers.find(p => p.id === peerId);
    if (!peer) return;

    this.pulseArcs.push({
      startX: direction === 'outbound' ? this.centerX : peer.x,
      startY: direction === 'outbound' ? this.centerY : peer.y,
      targetX: direction === 'outbound' ? peer.x : this.centerX,
      targetY: direction === 'outbound' ? peer.y : this.centerY,
      progress: 0,
      speed: 0.025, // completed in ~40 frames
      color: direction === 'outbound' ? '#39ff88' : '#00e5ff',
      targetPeer: peer,
      direction: direction,
    });
  }

  /**
   * Trigger a radial signal burst shockwave.
   */
  triggerSignalBurst(x, y, color = '#39ff88') {
    this.signalBursts.push({
      x,
      y,
      radius: 4,
      maxRadius: 40,
      opacity: 1,
      color,
    });
  }

  _startRenderLoop() {
    const render = (now) => {
      const delta = now - this.lastFrameTime;
      this.lastFrameTime = now;

      // Advance radar sweep angle
      this.sweepAngle = (this.sweepAngle + this.sweepSpeed * delta) % (2 * Math.PI);

      this._draw(now);
      requestAnimationFrame(render);
    };
    requestAnimationFrame(render);
  }

  _draw(now) {
    const ctx = this.ctx;
    ctx.clearRect(0, 0, this.width, this.height);

    const cx = this.centerX;
    const cy = this.centerY;
    const maxR = this.radius;

    // 1. Concentric Distance Grid Rings
    const ringCount = 4;
    for (let i = 1; i <= ringCount; i++) {
      const r = (maxR / ringCount) * i;
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, 2 * Math.PI);
      ctx.strokeStyle = i === ringCount ? 'rgba(57, 255, 136, 0.25)' : 'rgba(57, 255, 136, 0.08)';
      ctx.lineWidth = i === ringCount ? 1.5 : 1;
      ctx.setLineDash(i === ringCount ? [] : [4, 6]);
      ctx.stroke();
      ctx.setLineDash([]);

      // Range labels
      ctx.fillStyle = 'rgba(57, 255, 136, 0.35)';
      ctx.font = '9px "JetBrains Mono", monospace';
      ctx.fillText(`${i * 25}M`, cx + 6, cy - r + 12);
    }

    // 2. Azimuth Coordinate Axis Lines & Degree Marks
    ctx.beginPath();
    ctx.moveTo(cx - maxR, cy);
    ctx.lineTo(cx + maxR, cy);
    ctx.moveTo(cx, cy - maxR);
    ctx.lineTo(cx, cy + maxR);
    ctx.strokeStyle = 'rgba(57, 255, 136, 0.12)';
    ctx.lineWidth = 1;
    ctx.stroke();

    // Cardinal bearings
    ctx.fillStyle = 'rgba(57, 255, 136, 0.5)';
    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.fillText('000°', cx, cy - maxR - 8);
    ctx.fillText('090°', cx + maxR + 18, cy + 3);
    ctx.fillText('180°', cx, cy + maxR + 16);
    ctx.fillText('270°', cx - maxR - 18, cy + 3);

    // 3. Rotating Conic Radar Sweep Wedge
    ctx.save();
    const wedgeAngle = Math.PI / 3; // 60 degree sector
    const sweepGrad = ctx.createRadialGradient(cx, cy, 0, cx, cy, maxR);
    sweepGrad.addColorStop(0, 'rgba(57, 255, 136, 0.25)');
    sweepGrad.addColorStop(0.7, 'rgba(57, 255, 136, 0.08)');
    sweepGrad.addColorStop(1, 'rgba(57, 255, 136, 0)');

    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, maxR, this.sweepAngle - wedgeAngle, this.sweepAngle, false);
    ctx.closePath();
    ctx.fillStyle = sweepGrad;
    ctx.fill();

    // Leading Sweep Line
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(cx + maxR * Math.cos(this.sweepAngle), cy + maxR * Math.sin(this.sweepAngle));
    ctx.strokeStyle = 'rgba(57, 255, 136, 0.85)';
    ctx.lineWidth = 1.8;
    ctx.stroke();
    ctx.restore();

    // 4. Origin (This Device)
    ctx.save();
    // Breathing outer halo
    const haloScale = 1 + 0.2 * Math.sin(now * 0.003);
    ctx.beginPath();
    ctx.arc(cx, cy, 14 * haloScale, 0, 2 * Math.PI);
    ctx.strokeStyle = 'rgba(57, 255, 136, 0.25)';
    ctx.lineWidth = 1;
    ctx.stroke();

    // Core dot
    ctx.beginPath();
    ctx.arc(cx, cy, 5, 0, 2 * Math.PI);
    ctx.fillStyle = '#39ff88';
    ctx.shadowColor = '#39ff88';
    ctx.shadowBlur = 12;
    ctx.fill();
    ctx.restore();

    // Origin label
    ctx.fillStyle = '#d8e5ec';
    ctx.font = '11px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.fillText('THIS DEVICE', cx, cy + 26);
    ctx.fillStyle = 'rgba(57, 255, 136, 0.6)';
    ctx.font = '9px "JetBrains Mono", monospace';
    ctx.fillText(`[${this.localNode.sessionId || 'ONLINE'}]`, cx, cy + 38);

    // 5. Render Peer Blips
    for (const peer of this.peers) {
      this._drawPeerBlip(peer, now);
    }

    // 6. Render Active Pulse Arcs
    this._drawPulseArcs();

    // 7. Render Signal Bursts
    this._drawSignalBursts();
  }

  _drawPeerBlip(peer, now) {
    const ctx = this.ctx;
    const px = peer.x;
    const py = peer.y;

    // Calculate angle difference to current sweep line
    let angleDiff = this.sweepAngle - peer.angle;
    while (angleDiff < 0) angleDiff += 2 * Math.PI;
    while (angleDiff >= 2 * Math.PI) angleDiff -= 2 * Math.PI;

    // Detect if sweep just passed the blip
    if (angleDiff < 0.15) {
      this.blipFlashes[peer.id] = now;
    }

    const lastFlash = this.blipFlashes[peer.id] || 0;
    const flashAge = now - lastFlash;
    const flashFactor = Math.max(0, 1 - flashAge / 1200); // 1.2s decay

    // Color based on status
    let color = '#00e5ff'; // Discovered/Default Cyan
    if (peer.is_paired) {
      color = '#39ff88'; // Paired Signal Green
    } else if (peer.state === 'pending' || peer.pairing_code) {
      color = '#ffb830'; // Pairing Amber
    } else if (peer.state === 'rejected') {
      color = '#ff3b5c'; // Rejected Red
    }

    ctx.save();

    // Phosphor Flash Expanding Ring
    if (flashFactor > 0.05) {
      ctx.beginPath();
      ctx.arc(px, py, 8 + (1 - flashFactor) * 20, 0, 2 * Math.PI);
      ctx.strokeStyle = color;
      ctx.globalAlpha = flashFactor * 0.6;
      ctx.lineWidth = 1.2;
      ctx.stroke();
    }

    // Blip Core
    ctx.globalAlpha = 1;
    ctx.beginPath();
    ctx.arc(px, py, 6, 0, 2 * Math.PI);
    ctx.fillStyle = color;
    ctx.shadowColor = color;
    ctx.shadowBlur = 10 + flashFactor * 15;
    ctx.fill();

    // Hover Highlight
    if (this.hoveredPeer && this.hoveredPeer.id === peer.id) {
      ctx.beginPath();
      ctx.arc(px, py, 12, 0, 2 * Math.PI);
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    // Blip Label
    ctx.shadowBlur = 0;
    ctx.fillStyle = '#ffffff';
    ctx.font = '11px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.fillText(peer.name, px, py + 18);

    // State Subtext
    ctx.fillStyle = color;
    ctx.font = '9px "JetBrains Mono", monospace';
    let statusText = peer.is_paired ? '● SECURE' : (peer.pairing_code ? `[VERIFY: ${peer.pairing_code}]` : '○ UNPAIRED');
    ctx.fillText(statusText, px, py + 30);

    ctx.restore();
  }

  _drawPulseArcs() {
    const ctx = this.ctx;
    for (let i = this.pulseArcs.length - 1; i >= 0; i--) {
      const arc = this.pulseArcs[i];
      arc.progress += arc.speed;

      if (arc.progress >= 1) {
        // Trigger arrival burst shockwave
        this.triggerSignalBurst(arc.targetX, arc.targetY, arc.color);
        this.pulseArcs.splice(i, 1);
        continue;
      }

      // Compute current position along vector
      const currentX = arc.startX + (arc.targetX - arc.startX) * arc.progress;
      const currentY = arc.startY + (arc.targetY - arc.startY) * arc.progress;

      // Draw particle trail
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(arc.startX, arc.startY);
      ctx.lineTo(currentX, currentY);
      ctx.strokeStyle = arc.color;
      ctx.lineWidth = 2;
      ctx.shadowColor = arc.color;
      ctx.shadowBlur = 14;
      ctx.stroke();

      // Energy bullet head
      ctx.beginPath();
      ctx.arc(currentX, currentY, 4, 0, 2 * Math.PI);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.restore();
    }
  }

  _drawSignalBursts() {
    const ctx = this.ctx;
    for (let i = this.signalBursts.length - 1; i >= 0; i--) {
      const burst = this.signalBursts[i];
      burst.radius += 1.5;
      burst.opacity = Math.max(0, 1 - burst.radius / burst.maxRadius);

      if (burst.opacity <= 0) {
        this.signalBursts.splice(i, 1);
        continue;
      }

      ctx.save();
      ctx.beginPath();
      ctx.arc(burst.x, burst.y, burst.radius, 0, 2 * Math.PI);
      ctx.strokeStyle = burst.color;
      ctx.globalAlpha = burst.opacity;
      ctx.lineWidth = 2;
      ctx.shadowColor = burst.color;
      ctx.shadowBlur = 10;
      ctx.stroke();
      ctx.restore();
    }
  }
}
