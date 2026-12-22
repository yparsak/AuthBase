'use strict';

const fs = require('node:fs');
const path = require('node:path');

const LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };
const LOG_DIRECTORY = path.resolve(__dirname, '..', 'logs');
const LOG_FILE = path.join(LOG_DIRECTORY, 'app.log');

let logDirectoryReady = false;

function getThreshold() {
  const name = (process.env.LOG_LEVEL || 'info').toLowerCase();
  if (name === 'silent') return -1;
  return LEVELS[name] ?? LEVELS.info;
}

function serializeMeta(meta) {
  if (!meta) return '';
  const plain = {};
  for (const [key, value] of Object.entries(meta)) {
    plain[key] = value instanceof Error ? { message: value.message, stack: value.stack } : value;
  }
  return ` ${JSON.stringify(plain)}`;
}

function writeToFile(line) {
  try {
    if (!logDirectoryReady) {
      fs.mkdirSync(LOG_DIRECTORY, { recursive: true });
      logDirectoryReady = true;
    }
    fs.appendFile(LOG_FILE, line, () => {});
  } catch {
    // Logging must never take the app down.
  }
}

function log(level, message, meta) {
  if (LEVELS[level] > getThreshold()) return;
  const line = `${new Date().toISOString()} ${level.toUpperCase()} ${message}${serializeMeta(meta)}\n`;
  const stream = level === 'error' || level === 'warn' ? process.stderr : process.stdout;
  stream.write(line);
  writeToFile(line);
}

module.exports = {
  error: (message, meta) => log('error', message, meta),
  warn: (message, meta) => log('warn', message, meta),
  info: (message, meta) => log('info', message, meta),
  debug: (message, meta) => log('debug', message, meta),
};
