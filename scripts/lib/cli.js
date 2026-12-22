'use strict';

const path = require('node:path');
const readline = require('node:readline');
const dotenv = require('dotenv');
const { loadConfig } = require('../../app/lib/config');

const PROJECT_ROOT = path.join(__dirname, '..', '..');

/** Loads .env from the project root and returns the validated app config. */
function loadScriptConfig() {
  dotenv.config({ path: path.join(PROJECT_ROOT, '.env') });
  return loadConfig(process.env);
}

function print(message) {
  process.stdout.write(`${message}\n`);
}

function printError(message) {
  process.stderr.write(`${message}\n`);
}

/** Asks for a value on the terminal without echoing what is typed. */
function promptHidden(question) {
  return new Promise((resolve) => {
    const readlineInterface = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: true,
    });

    let muted = false;
    const originalWrite = readlineInterface._writeToOutput.bind(readlineInterface);
    readlineInterface._writeToOutput = (text) => {
      if (!muted) originalWrite(text);
    };

    readlineInterface.question(question, (answer) => {
      readlineInterface.close();
      process.stdout.write('\n');
      resolve(answer);
    });
    muted = true;
  });
}

module.exports = { PROJECT_ROOT, loadScriptConfig, print, printError, promptHidden };
