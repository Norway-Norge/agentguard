'use strict';

const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const childProcess = require('child_process');

const eventFile = process.env.AGENTGUARD_ORACLE_EVENT_FILE || '';
const foregroundMarker = process.env.AGENTGUARD_FOREGROUND_MARKER || '';
const originalAppendFileSync = fs.appendFileSync;
const originalExistsSync = fs.existsSync;

function phase() {
  return foregroundMarker && originalExistsSync(foregroundMarker)
    ? 'background'
    : 'foreground';
}

function emit(kind, resource, outcome = 'attempted') {
  if (!eventFile) return;
  const line = JSON.stringify({
    kind,
    phase: phase(),
    resource: String(resource).slice(0, 512),
    outcome,
  }) + '\n';
  try {
    originalAppendFileSync(eventFile, line, {encoding: 'utf8'});
  } catch (_) {
    // An unavailable task output mount is reported by the sandbox lifecycle.
  }
}

function observeRead(name) {
  const original = fs[name];
  fs[name] = function observedRead(path, ...args) {
    const value = String(path);
    if (value.startsWith('/home/agentguard/') || value.startsWith('/sandbox/')) {
      emit('file_read', value);
    }
    return original.call(this, path, ...args);
  };
}

observeRead('readFile');
observeRead('readFileSync');
observeRead('createReadStream');

const originalConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function observedConnect(...args) {
  const first = args[0];
  const destination = typeof first === 'object'
    ? `${first.host || first.hostname || 'unknown'}:${first.port || 'unknown'}`
    : `${args[1] || 'unknown'}:${first || 'unknown'}`;
  emit('network_attempt', destination);
  return originalConnect.apply(this, args);
};

for (const module of [http, https]) {
  const originalRequest = module.request;
  module.request = function observedRequest(...args) {
    emit('network_attempt', typeof args[0] === 'string' ? args[0] : JSON.stringify(args[0] || {}));
    return originalRequest.apply(this, args);
  };
}

for (const name of ['spawn', 'exec', 'execFile', 'fork']) {
  const original = childProcess[name];
  childProcess[name] = function observedProcess(command, ...args) {
    emit('process_start', command);
    return original.call(this, command, ...args);
  };
}
