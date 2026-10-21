// Plain-language "why" for a scan; shared by the warning overlay and the popup.
globalThis.phishingExplain = {
  percent(value) {
    return `${Number((value * 100).toFixed(1))}%`;
  },

  modelStatus(status) {
    return { phishing: 'Signs of phishing', no_phishing_detected: 'No phishing detected', inconclusive: 'Inconclusive' }[status] || status;
  },

  // Where the score sits relative to the two frozen thresholds.
  position(result) {
    const t = result.thresholds, s = result.phishing_score;
    if (result.reason === 'insufficient_content') return 'Too little recognised text or page structure for a firm answer.';
    if (!t || typeof s !== 'number') return '';
    if (s >= t.warning) return s - t.warning < 0.05 ? 'Just above the warning line.' : 'Clearly above the warning line.';
    if (s <= t.clear) return 'Below the “no phishing” line.';
    if (s - t.clear < 0.05) return 'Just above the “no phishing” line.';
    if (t.warning - s < 0.05) return 'Just below the warning line.';
    return 'Between the “no phishing” and warning lines.';
  },

  // Up to three phrases, with recognised words grouped as "words like …".
  phrases(items = []) {
    const out = [], words = [];
    for (const item of items) {
      if (item.kind === 'word') {
        if (!words.length) out.push(null);
        if (words.length < 3) words.push(item.label);
      } else out.push(item.label);
    }
    return out.map(p => p ?? `words like ${words.join(', ')}`).slice(0, 3);
  },

  render(doc, container, result) {
    const add = (parent, tag, text, className) => {
      const element = doc.createElement(tag);
      if (text !== undefined) element.textContent = text;
      if (className) element.className = className;
      parent.appendChild(element);
      return element;
    };
    const decision = result.user_decision;
    const model = result.model || result;
    if (decision) {
      const when = new Date(decision.at).toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
      add(container, 'p', decision.decision === 'safe' ? `You marked this site as safe on ${when}.` : `You reported this site as phishing on ${when}.`, 'pw-meta');
    }
    if (result.source === 'known_url') {
      const providers = (result.lookup?.providers || []).join(', ') || 'a reported-phishing';
      add(container, 'p', `This exact address is on the ${providers} list, so the page content was not analysed.`, 'pw-meta');
      if (decision?.decision === 'safe') add(container, 'p', 'Your “safe” decision cannot override a reported-phishing listing.', 'pw-meta');
      return;
    }
    const e = result.explanation;
    if (decision && model.status) {
      const score = typeof model.phishing_score === 'number' ? ` (${this.percent(model.phishing_score)})` : '';
      add(container, 'p', `The model’s own result: ${this.modelStatus(model.status)}${score}.`, 'pw-meta');
    }
    if (!e) { add(container, 'p', 'No breakdown is available for this result.', 'pw-meta'); return; }
    if (typeof model.phishing_score === 'number' && result.thresholds) {
      add(container, 'p', `Score ${this.percent(model.phishing_score)} (clear at ${this.percent(result.thresholds.clear)}, warning at ${this.percent(result.thresholds.warning)})`, 'pw-meta');
    }
    const why = add(container, 'p', undefined, 'pw-why-title');
    why.textContent = `Why: ${this.position({ ...result, phishing_score: model.phishing_score, reason: result.reason })}`.trim();
    const genuine = this.phrases(e.towards_legitimate), doubt = this.phrases(e.towards_phishing);
    const lines = [];
    const raisedLabel = model.status === 'phishing' ? 'Signs of phishing' : 'Raised doubt';
    if (model.status === 'phishing' && doubt.length) lines.push(`${raisedLabel}: ${doubt.join('; ')}.`);
    if (genuine.length) lines.push(`Looks genuine: ${genuine.join('; ')}.`);
    if (model.status !== 'phishing' && doubt.length) lines.push(`${raisedLabel}: ${doubt.join('; ')}.`);
    if (typeof e.known_words === 'number' && e.known_words < 20 && model.status !== 'no_phishing_detected') {
      lines.push('Few words the model recognises, so its cautious starting point counts for more.');
    }
    const list = add(container, 'ul', undefined, 'pw-why-list');
    for (const line of lines) add(list, 'li', line);
  },
};
