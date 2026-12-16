// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// The input is valid UTF-8 and every character the three patterns can
// match is ASCII, so the text is handled as latin1: each byte becomes
// one code unit, non-ASCII bytes pass through untouched, and writing
// latin1 restores the exact original bytes around every replacement.
// One-byte strings also keep the regular-expression engine on its
// fastest path. The three passes run in the brief's exact order:
// keys first, then emails on the result, then cards on that result.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Non-capturing group: same matches as (sk|pk|mfk), less bookkeeping.
const keyPattern = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const cardPattern = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// The email pattern /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
// is by far the slowest of the three as a regular expression: the
// engine retries its greedy local part at almost every position.
// This scanner reproduces that pattern's exact leftmost-match
// behaviour while only ever looking at '@' signs. For each '@', the
// local part is the maximal run of local characters ending there
// (clipped at the resume point after the previous match, exactly as
// the global search resumes), and the domain part takes the longest
// [A-Za-z0-9.-]+ run that still leaves a dot followed by at least
// two letters, which is where the greedy domain gives characters
// back to. The match then extends over the whole letter run.
const localChar = new Uint8Array(256);
const domainChar = new Uint8Array(256);
const letterChar = new Uint8Array(256);
for (const ch of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-') {
  localChar[ch.charCodeAt(0)] = 1;
}
for (const ch of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-') {
  domainChar[ch.charCodeAt(0)] = 1;
}
for (const ch of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') {
  letterChar[ch.charCodeAt(0)] = 1;
}

function maskEmails(text) {
  const length = text.length;
  let pieces = null;
  let copied = 0;
  let resume = 0;
  for (;;) {
    const at = text.indexOf('@', resume);
    if (at < 0) break;
    let start = at;
    while (start > resume && localChar[text.charCodeAt(start - 1)]) start--;
    if (start === at) {
      resume = at + 1;
      continue;
    }
    let domainEnd = at + 1;
    while (domainEnd < length && domainChar[text.charCodeAt(domainEnd)]) domainEnd++;
    let matchEnd = -1;
    for (let dot = domainEnd - 1; dot >= at + 2; dot--) {
      if (
        text.charCodeAt(dot) === 46 &&
        dot + 2 < length &&
        letterChar[text.charCodeAt(dot + 1)] &&
        letterChar[text.charCodeAt(dot + 2)]
      ) {
        matchEnd = dot + 3;
        while (matchEnd < length && letterChar[text.charCodeAt(matchEnd)]) matchEnd++;
        break;
      }
    }
    if (matchEnd < 0) {
      resume = at + 1;
      continue;
    }
    if (pieces === null) pieces = [];
    pieces.push(text.slice(copied, start), '[EMAIL]');
    copied = matchEnd;
    resume = matchEnd;
  }
  if (pieces === null) return text;
  pieces.push(text.slice(copied));
  return pieces.join('');
}

const inputName = readdirSync('/input')[0];
const raw = readFileSync('/input/' + inputName, 'latin1');

const sanitized = maskEmails(raw.replace(keyPattern, '[KEY]')).replace(
  cardPattern,
  '[CARD]',
);

writeFileSync('/output/' + inputName.replace(/\.in$/, '.out'), sanitized, 'latin1');
