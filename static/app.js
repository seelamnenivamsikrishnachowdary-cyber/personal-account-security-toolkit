const passwordInput = document.querySelector('#password-input');
const togglePassword = document.querySelector('#toggle-password');
const strengthMeter = document.querySelector('#strength-meter');
const strengthFill = document.querySelector('#strength-fill');
const strengthLabel = document.querySelector('#strength-label');
const strengthScore = document.querySelector('#strength-score');
const strengthSummary = document.querySelector('#strength-summary');
const strengthSuggestions = document.querySelector('#strength-suggestions');
const breachButton = document.querySelector('#breach-button');
const breachResult = document.querySelector('#breach-result');

const commonPasswords = new Set([
  '123456', '123456789', '12345678', 'password', 'password1', '1234567890',
  'qwerty', 'qwerty123', '111111', 'abc123', '123123', 'iloveyou', 'admin',
  'letmein', 'welcome', 'monkey', 'dragon', 'football', 'sunshine', 'princess',
]);
const commonWords = ['password', 'welcome', 'admin', 'letmein', 'qwerty', 'iloveyou', 'troubador', 'troubadore'];
const sequences = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

function normalizedPassword(password) {
  return password.toLowerCase().replace(/[013457@$!]/g, (character) => ({
    '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i',
  })[character]);
}

function crackTime(entropyBits) {
  const log10Seconds = entropyBits / Math.LOG2E / Math.LN10 - 10;
  if (log10Seconds < 0) return 'less than a second';
  if (log10Seconds > 19.5) return 'more than 1 trillion years';
  const units = [
    ['year', Math.log10(60 * 60 * 24 * 365)],
    ['day', Math.log10(60 * 60 * 24)],
    ['hour', Math.log10(60 * 60)],
    ['minute', Math.log10(60)],
    ['second', 0],
  ];
  for (const [unit, divisor] of units) {
    if (log10Seconds >= divisor) {
      const count = 10 ** (log10Seconds - divisor);
      const rounded = count >= 100 ? Math.round(count / 10) * 10 : Math.max(1, Math.round(count));
      return `${rounded.toLocaleString()} ${unit}${rounded === 1 ? '' : 's'}`;
    }
  }
  return 'less than a second';
}

function analyzePassword(password) {
  const suggestions = [];
  if (!password) return { score: 0, label: 'Waiting for input', suggestions, summary: 'Your analysis stays in this tab.' };

  const lower = password.toLowerCase();
  const normalized = normalizedPassword(password);
  const groups = [/[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)];
  let poolSize = 0;
  if (groups[0] || groups[1]) poolSize += 26;
  if (groups[2]) poolSize += 10;
  if (groups[3]) poolSize += 33;

  let score = Math.min(75, password.length * 3.5);
  score += groups.filter(Boolean).length * 5;
  let entropy = password.length * Math.log2(Math.max(poolSize, 1));
  let penalty = 0;

  if (password.length < 12) suggestions.push('Increase length to at least 12 characters.');
  else if (password.length < 16) suggestions.push('Consider 16 or more characters for stronger protection.');
  else suggestions.push('Good length. Long, unique passwords are harder to guess.');
  if (!groups[1]) suggestions.push('Add an uppercase letter or use a longer passphrase.');
  if (!groups[2]) suggestions.push('Add digits, or use more unrelated words.');
  if (!groups[3]) suggestions.push('Add a symbol, or use more unrelated words.');

  const exactCommon = commonPasswords.has(lower) || commonPasswords.has(normalized);
  const matchedCommonWord = commonWords.find((word) => normalized.includes(word));
  if (exactCommon || matchedCommonWord) {
    penalty += exactCommon ? 40 : 35;
    suggestions.unshift(`Avoid the common password or word '${matchedCommonWord || lower}'.`);
  }
  if (/(.)\1{2,}/.test(lower)) {
    penalty += 12;
    suggestions.push('Avoid repeating the same character several times.');
  }
  const hasShortNumericSequence = /(?:012|123|234|345|456|567|678|789|987|876|765|654|543|432|321|210)/.test(password);
  const hasSequence = hasShortNumericSequence || sequences.some((sequence) => {
    for (let index = 0; index <= sequence.length - 4; index += 1) {
      const part = sequence.slice(index, index + 4);
      if (lower.includes(part) || lower.includes([...part].reverse().join(''))) return true;
    }
    return false;
  });
  if (hasSequence) {
    penalty += 18;
    suggestions.push('Avoid keyboard walks and simple sequences such as 1234.');
  }
  if (/(?:19|20)\d{2}|\b\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?\b/.test(password)) {
    penalty += 8;
    suggestions.push('Avoid years and dates that may be easy to guess.');
  }
  if (password.length < 8) {
    penalty += 15;
    suggestions.unshift('Use at least 8 characters; longer is much better.');
  }
  if (hasSequence || exactCommon || matchedCommonWord || /(.)\1{2,}/.test(lower)) entropy *= 0.4;

  score = Math.max(0, Math.min(100, Math.round(score - penalty)));
  const label = score < 25 ? 'Weak' : score < 50 ? 'Fair' : score < 75 ? 'Good' : 'Very strong';
  const uniqueSuggestions = [...new Set(suggestions)].slice(0, 5);
  return {
    score,
    label,
    suggestions: uniqueSuggestions,
    summary: `Estimated offline guessing time: ${crackTime(entropy)}. Avoid reusing this password across accounts.`,
  };
}

function renderStrength() {
  const result = analyzePassword(passwordInput.value);
  strengthLabel.textContent = result.label;
  strengthScore.textContent = `${result.score} / 100`;
  strengthFill.style.width = `${result.score}%`;
  strengthFill.style.backgroundColor = result.score < 25 ? '#b94a40' : result.score < 50 ? '#d28a3c' : '#277656';
  strengthMeter.setAttribute('aria-valuenow', String(result.score));
  strengthSummary.textContent = result.summary;
  strengthSuggestions.replaceChildren();
  result.suggestions.forEach((suggestion) => {
    const item = document.createElement('li');
    item.textContent = suggestion;
    if (suggestion.startsWith('Good length')) item.classList.add('good');
    strengthSuggestions.append(item);
  });
  breachButton.disabled = !passwordInput.value;
  breachResult.textContent = passwordInput.value
    ? 'Password changed. Check the current value to see its breach status.'
    : 'Enter a password above to begin.';
}

passwordInput.addEventListener('input', renderStrength);
togglePassword.addEventListener('click', () => {
  const reveal = passwordInput.type === 'password';
  passwordInput.type = reveal ? 'text' : 'password';
  togglePassword.setAttribute('aria-label', reveal ? 'Hide password' : 'Show password');
  togglePassword.title = reveal ? 'Hide password' : 'Show password';
});

breachButton.addEventListener('click', async () => {
  const password = passwordInput.value;
  if (!password) return;
  if (!window.crypto?.subtle) {
    breachResult.textContent = 'This browser does not support secure local hashing. Try a current browser over HTTPS.';
    return;
  }

  breachButton.disabled = true;
  breachButton.querySelector('span').textContent = 'Checking...';
  breachResult.textContent = 'Hashing in this browser; checking an anonymized prefix...';
  try {
    const bytes = new TextEncoder().encode(password);
    const hashBuffer = await crypto.subtle.digest('SHA-1', bytes);
    const hash = [...new Uint8Array(hashBuffer)].map((byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
    const response = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, {
      headers: { 'Add-Padding': 'true' },
      cache: 'no-store',
    });
    if (!response.ok) throw new Error('The breach service returned an error.');
    const suffixes = await response.text();
    const suffix = hash.slice(5);
    const match = suffixes.split(/\r?\n/).map((line) => line.split(':')).find(([candidate]) => candidate === suffix);
    if (match) {
      const count = Number.parseInt(match[1], 10);
      breachResult.textContent = `Found in ${count.toLocaleString()} known breach occurrences. Change it anywhere you use it; do not reuse it.`;
    } else {
      breachResult.textContent = 'Not found in the known leaked set. This does not mean the password is safe.';
    }
  } catch (error) {
    breachResult.textContent = 'Could not complete the breach lookup. Your password was not sent to this app.';
  } finally {
    breachButton.disabled = !passwordInput.value;
    breachButton.querySelector('span').textContent = 'Check this password';
  }
});

document.querySelector('#url-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const urlInput = document.querySelector('#url-input');
  const urlResult = document.querySelector('#url-result');
  const submitButton = document.querySelector('.url-submit');
  const riskLabel = document.querySelector('#url-risk');
  const scoreLabel = document.querySelector('#url-score');
  const reasonsList = document.querySelector('#url-reasons');
  const reputationNote = document.querySelector('#url-reputation');
  const url = urlInput.value.trim();
  if (!url) {
    riskLabel.textContent = 'Enter a URL first';
    return;
  }

  submitButton.disabled = true;
  submitButton.querySelector('span').textContent = 'Checking';
  urlResult.removeAttribute('data-risk');
  riskLabel.textContent = 'Checking signals...';
  scoreLabel.textContent = '';
  reasonsList.replaceChildren();
  reputationNote.textContent = '';
  try {
    const response = await fetch('/check-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Could not check this URL.');
    urlResult.dataset.risk = result.risk;
    riskLabel.textContent = `${result.risk} risk`; 
    scoreLabel.textContent = `SCORE ${result.score} / 100`;
    result.reasons.forEach((reason) => {
      const item = document.createElement('li');
      item.textContent = reason;
      reasonsList.append(item);
    });
    const reputation = result.reputation;
    reputationNote.textContent = reputation.message || (reputation.status === 'threat'
      ? `Reputation match: ${reputation.categories.join(', ')}.`
      : 'No known threats found by the configured reputation service.');
  } catch (error) {
    urlResult.removeAttribute('data-risk');
    riskLabel.textContent = error.message || 'Check unavailable';
    const item = document.createElement('li');
    item.textContent = 'No conclusion could be reached. Check the URL and try again later.';
    reasonsList.append(item);
  } finally {
    submitButton.disabled = false;
    submitButton.querySelector('span').textContent = 'Inspect';
  }
});

renderStrength();
