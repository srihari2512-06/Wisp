/**
 * WISP // Dashboard Controller & WebSocket Client
 * Connects to local 127.0.0.1 control socket, manages state, Hexagonal Pairing UI,
 * decaying activity log, and drag-and-drop payloads.
 */

document.addEventListener('DOMContentLoaded', () => {
  const canvas = document.getElementById('radar-canvas');
  let radar = null;
  let ws = null;
  let currentPeers = [];
  let selectedPeer = null;
  let pendingPairingPeer = null;

  // DOM Elements
  const nodeNameEl = document.getElementById('node-name');
  const sessionIdEl = document.getElementById('session-id');
  const peerCountEl = document.getElementById('peer-count');
  const wsStatusEl = document.getElementById('ws-status');
  const decayLogEl = document.getElementById('decay-log');

  // Pairing Modal Elements
  const pairingModal = document.getElementById('pairing-modal');
  const hexPeerName = document.getElementById('hex-peer-name');
  const hexCode = document.getElementById('hex-code');
  const hexStatus = document.getElementById('hex-status');
  const btnHexConfirm = document.getElementById('btn-hex-confirm');
  const btnHexReject = document.getElementById('btn-hex-reject');

  // Peer Drawer Elements
  const peerDrawer = document.getElementById('peer-drawer');
  const drawerPeerName = document.getElementById('drawer-peer-name');
  const drawerPeerIp = document.getElementById('drawer-peer-ip');
  const drawerStateBadge = document.getElementById('drawer-state-badge');
  const drawerTextInput = document.getElementById('drawer-text-input');
  const btnDrawerSend = document.getElementById('btn-drawer-send');
  const btnDrawerSendClipboard = document.getElementById('btn-drawer-send-clipboard');
  const btnDrawerPair = document.getElementById('btn-drawer-pair');
  const btnCloseDrawer = document.getElementById('btn-close-drawer');
  const btnQuickSyncClipboard = document.getElementById('btn-quick-sync-clipboard');

  // Initialize Radar Canvas
  radar = new WispRadar(canvas, (clickedPeer) => {
    openPeerDrawer(clickedPeer);
  });

  // Connect to Local Control Server WebSocket
  function connectWebSocket() {
    const loc = window.location;
    const wsProto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${wsProto}//${loc.host}/ws/events`;

    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
      wsStatusEl.textContent = 'LAN: ACTIVE';
      wsStatusEl.style.color = '#39ff88';
      addDecayingLog('DAEMON CONNECTED', 'Local control channel established (127.0.0.1)', 'receive');
    };

    ws.onclose = () => {
      wsStatusEl.textContent = 'LAN: RECONNECTING...';
      wsStatusEl.style.color = '#ffb830';
      setTimeout(connectWebSocket, 1500);
    };

    ws.onerror = (err) => {
      console.error('WS Error:', err);
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        handleServerEvent(msg);
      } catch (e) {
        console.error('Failed to parse WS message:', e);
      }
    };
  }

  function handleServerEvent(msg) {
    const { event, data } = msg;

    if (event === 'init') {
      const daemon = data.daemon;
      nodeNameEl.textContent = daemon.device_name;
      sessionIdEl.textContent = daemon.session_id;
      radar.setLocalNode({ name: daemon.device_name, sessionId: daemon.session_id });
      updatePeers(data.peers || []);
    } else if (event === 'peers') {
      updatePeers(data || []);
    } else if (event === 'peer_joined') {
      addPeer(data);
      addDecayingLog('PEER DISCOVERED', `${data.name} (${data.ip})`, 'receive');
      if (data.pairing_code && !data.is_paired) {
        showPairingModal(data);
      }
    } else if (event === 'peer_left') {
      removePeer(data.id);
      addDecayingLog('PEER DEPARTED', `Session ${data.id} disconnected`, 'error');
    } else if (event === 'peer_updated') {
      updatePeer(data);
      if (data.pairing_code && !data.is_paired && (!pendingPairingPeer || pendingPairingPeer.id === data.id)) {
        showPairingModal(data);
      }
    } else if (event === 'pairing_event' || event === 'pairing_confirmed') {
      const peerId = data.peer_id || data.peer?.id;
      const peerName = data.peer_name || data.peer?.name;
      const isPaired = data.is_paired;
      
      if (isPaired) {
        hidePairingModal();
        addDecayingLog('SECURITY VERIFIED', `X25519 ECDH established with ${peerName}`, 'pairing');
      } else if (data.code) {
        const targetPeer = currentPeers.find(p => p.id === peerId) || { id: peerId, name: peerName, pairing_code: data.code };
        targetPeer.pairing_code = data.code;
        showPairingModal(targetPeer);
      }
      refreshPeers();
    } else if (event === 'pairing_rejected') {
      hidePairingModal();
      addDecayingLog('PAIRING REJECTED', `Pairing with ${data.peer_name || 'peer'} aborted`, 'error');
      refreshPeers();
    } else if (event === 'message_sent') {
      radar.animateTransmission(data.to_id, 'outbound');
      const payloadType = data.is_clipboard ? 'Clipboard' : 'Payload';
      addDecayingLog('TRANSMITTED', `Encrypted ${payloadType} -> ${data.to_name} (${data.bytes} B)`, 'send');
    } else if (event === 'message_received') {
      radar.animateTransmission(data.sender_id, 'inbound');
      const payloadType = data.is_clipboard ? 'Clipboard' : 'Payload';
      addDecayingLog('RECEIVED & COPIED', `Decrypted ${payloadType} from ${data.sender_name} (${data.bytes} B)`, 'receive');
    }
  }

  function updatePeers(peersList) {
    currentPeers = peersList;
    peerCountEl.textContent = peersList.length;
    radar.setPeers(peersList);

    // If selected peer in drawer was updated, sync UI
    if (selectedPeer) {
      const updated = peersList.find(p => p.id === selectedPeer.id);
      if (updated) openPeerDrawer(updated);
      else closePeerDrawer();
    }
  }

  function addPeer(peer) {
    const existingIdx = currentPeers.findIndex(p => p.id === peer.id);
    if (existingIdx >= 0) {
      currentPeers[existingIdx] = peer;
    } else {
      currentPeers.push(peer);
    }
    updatePeers(currentPeers);
  }

  function removePeer(peerId) {
    currentPeers = currentPeers.filter(p => p.id !== peerId);
    updatePeers(currentPeers);
  }

  function updatePeer(peer) {
    const idx = currentPeers.findIndex(p => p.id === peer.id);
    if (idx >= 0) {
      currentPeers[idx] = peer;
      updatePeers(currentPeers);
    }
  }

  function refreshPeers() {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ action: 'get_peers' }));
    }
  }

  // Decaying Activity Log Implementation (~12 seconds visible decay)
  function addDecayingLog(title, message, type = 'send') {
    const entry = document.createElement('div');
    entry.className = `decay-entry type-${type}`;

    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0];

    entry.innerHTML = `
      <div class="decay-header">
        <span class="decay-title">${title}</span>
        <span class="decay-time">${timeStr}</span>
      </div>
      <div class="decay-msg">${message}</div>
      <div class="decay-progress-bar"></div>
    `;

    decayLogEl.prepend(entry);

    const durationMs = 12000;
    const startTime = performance.now();
    const bar = entry.querySelector('.decay-progress-bar');

    const interval = setInterval(() => {
      const elapsed = performance.now() - startTime;
      const progress = Math.max(0, 1 - elapsed / durationMs);
      bar.style.transform = `scaleX(${progress})`;

      if (progress < 0.3) {
        // Visibly decay (fade opacity + shrink)
        entry.style.opacity = (progress / 0.3).toString();
        entry.style.transform = `scale(${0.95 + 0.05 * (progress / 0.3)})`;
      }

      if (elapsed >= durationMs) {
        clearInterval(interval);
        entry.remove();
      }
    }, 50);
  }

  // Hexagonal Pairing Token Modal UI
  function showPairingModal(peer) {
    pendingPairingPeer = peer;
    hexPeerName.textContent = peer.name;
    const rawCode = peer.pairing_code || '000000';
    hexCode.textContent = `${rawCode.slice(0, 3)} ${rawCode.slice(3)}`;
    hexStatus.textContent = peer.state === 'confirmed_local' ? 'WAITING FOR REMOTE' : 'VERIFICATION CODE';
    pairingModal.style.display = 'flex';
  }

  function hidePairingModal() {
    pendingPairingPeer = null;
    pairingModal.style.display = 'none';
  }

  btnHexConfirm.addEventListener('click', () => {
    if (!pendingPairingPeer || !ws) return;
    ws.send(JSON.stringify({ action: 'confirm', to: pendingPairingPeer.name }));
    hexStatus.textContent = 'CONFIRMING...';
    btnHexConfirm.disabled = true;
    setTimeout(() => { btnHexConfirm.disabled = false; }, 2000);
  });

  btnHexReject.addEventListener('click', () => {
    if (!pendingPairingPeer || !ws) return;
    ws.send(JSON.stringify({ action: 'reject', to: pendingPairingPeer.name }));
    hidePairingModal();
  });

  // Peer Action Drawer UI
  function openPeerDrawer(peer) {
    selectedPeer = peer;
    drawerPeerName.textContent = peer.name;
    drawerPeerIp.textContent = `${peer.ip}:${peer.port}`;

    if (peer.is_paired) {
      drawerStateBadge.textContent = 'SECURE (PAIRED)';
      drawerStateBadge.style.color = '#39ff88';
      drawerStateBadge.style.borderColor = '#39ff88';
      btnDrawerPair.style.display = 'none';
      btnDrawerSend.style.display = 'inline-flex';
      btnDrawerSendClipboard.style.display = 'inline-flex';
    } else {
      drawerStateBadge.textContent = peer.pairing_code ? `PENDING (${peer.pairing_code})` : 'UNPAIRED';
      drawerStateBadge.style.color = '#ffb830';
      drawerStateBadge.style.borderColor = '#ffb830';
      btnDrawerPair.style.display = 'inline-flex';
    }

    peerDrawer.style.display = 'block';
  }

  function closePeerDrawer() {
    selectedPeer = null;
    peerDrawer.style.display = 'none';
    drawerTextInput.value = '';
  }

  btnCloseDrawer.addEventListener('click', closePeerDrawer);

  btnDrawerSend.addEventListener('click', () => {
    if (!selectedPeer || !ws) return;
    const text = drawerTextInput.value.trim();
    if (!text) return;

    ws.send(JSON.stringify({
      action: 'send',
      to: selectedPeer.name,
      text: text,
      clipboard: false,
    }));
    drawerTextInput.value = '';
  });

  btnDrawerSendClipboard.addEventListener('click', () => {
    if (!selectedPeer || !ws) return;
    ws.send(JSON.stringify({
      action: 'send',
      to: selectedPeer.name,
      text: '',
      clipboard: true,
    }));
  });

  btnDrawerPair.addEventListener('click', () => {
    if (!selectedPeer) return;
    if (selectedPeer.pairing_code) {
      showPairingModal(selectedPeer);
    } else if (ws) {
      ws.send(JSON.stringify({ action: 'confirm', to: selectedPeer.name }));
    }
  });

  // Quick Action: Sync Clipboard to first available paired peer (or SPACE hotkey)
  function quickSyncClipboard() {
    const pairedPeers = currentPeers.filter(p => p.is_paired);
    if (pairedPeers.length === 0) {
      addDecayingLog('NO PAIRED PEERS', 'Pair with a peer first before syncing clipboard', 'error');
      return;
    }
    const target = pairedPeers[0];
    if (ws) {
      ws.send(JSON.stringify({
        action: 'send',
        to: target.name,
        text: '',
        clipboard: true,
      }));
    }
  }

  btnQuickSyncClipboard.addEventListener('click', quickSyncClipboard);

  window.addEventListener('keydown', (e) => {
    // Spacebar hotkey to sync clipboard when not typing in textarea
    if (e.code === 'Space' && document.activeElement.tagName !== 'TEXTAREA' && document.activeElement.tagName !== 'INPUT') {
      e.preventDefault();
      quickSyncClipboard();
    }
  });

  // Drag and Drop Text Support onto Blips / Radar
  window.addEventListener('dragover', (e) => {
    e.preventDefault();
  });

  window.addEventListener('drop', (e) => {
    e.preventDefault();
    const droppedText = e.dataTransfer.getData('text');
    if (!droppedText) return;

    const targetPeer = radar.hoveredPeer || currentPeers.find(p => p.is_paired) || currentPeers[0];
    if (targetPeer && ws) {
      ws.send(JSON.stringify({
        action: 'send',
        to: targetPeer.name,
        text: droppedText,
        clipboard: false,
      }));
      addDecayingLog('DROP TRANSMIT', `Dropped payload sent to ${targetPeer.name}`, 'send');
    }
  });

  // Initial connect
  connectWebSocket();
});
