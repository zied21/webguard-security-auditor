(() => {
  initializeAuditForm();

  function initializeAuditForm() {
    const form = document.getElementById('audit-form');
    if (!form) return;

    const fileInput = document.getElementById('file');
    const fileName = document.getElementById('file-name');
    const dropZone = document.getElementById('file-drop');
    const errorBox = document.getElementById('form-error');
    const progressPanel = document.getElementById('audit-progress');
    const progressBar = document.getElementById('progress-bar');
    const submitButton = document.getElementById('start-audit');

    fileInput.addEventListener('change', () => { fileName.textContent = fileInput.files.length ? fileInput.files[0].name : ''; });
    ['dragenter', 'dragover'].forEach(eventName => dropZone.addEventListener(eventName, event => { event.preventDefault(); dropZone.classList.add('drag-active'); }));
    ['dragleave', 'drop'].forEach(eventName => dropZone.addEventListener(eventName, event => { event.preventDefault(); dropZone.classList.remove('drag-active'); }));
    dropZone.addEventListener('drop', event => {
      const file = event.dataTransfer.files[0];
      if (!file) return;
      const transfer = new DataTransfer();
      transfer.items.add(file);
      fileInput.files = transfer.files;
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });

    form.addEventListener('submit', async event => {
      event.preventDefault();
      errorBox.textContent = '';
      document.getElementById('progress-result').hidden = true;
      submitButton.disabled = true;
      submitButton.innerHTML = '<span class="button-spinner" aria-hidden="true"></span> Starting audit';
      try {
        const response = await fetch('/api/audits', { method: 'POST', body: new FormData(form), headers: { Accept: 'application/json' } });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error || 'Unable to start this audit.');
        progressPanel.hidden = false;
        progressPanel.scrollIntoView({ behavior: 'smooth', block: 'center' });
        await pollAudit(payload.status_url, payload.id);
      } catch (error) {
        errorBox.textContent = error.message || 'A network error occurred.';
      } finally {
        submitButton.disabled = false;
        submitButton.innerHTML = '<i class="bi bi-play-fill"></i> START SECURITY AUDIT';
      }
    });

    async function pollAudit(statusUrl, auditId) {
      let finished = false;
      while (!finished) {
        const response = await fetch(statusUrl, { headers: { Accept: 'application/json' } });
        if (!response.ok) throw new Error('Audit status is unavailable.');
        const job = await response.json();
        const completed = Number(job.completed) || 0;
        const total = Number(job.total) || 0;
        const results = Array.isArray(job.results) ? job.results : [];
        const percent = total ? Math.round((completed / total) * 100) : 0;
        progressBar.style.width = `${percent}%`;
        progressBar.setAttribute('aria-valuenow', String(percent));
        document.getElementById('completed-count').textContent = String(completed);
        document.getElementById('pending-count').textContent = String(Math.max(total - completed, 0));
        document.getElementById('checks-count').textContent = String(results.reduce((sum, result) => sum + (result.checks || []).length, 0));
        document.getElementById('progress-count').textContent = `${completed} of ${total} websites completed`;
        document.getElementById('progress-state').textContent = job.status === 'completed' ? 'All audit results received.' : 'Waiting for completed results from the audit engine.';
        renderCompletedSites(results);
        if (job.status === 'completed') {
          document.getElementById('progress-engine-label').textContent = 'AUDIT COMPLETE';
          const resultBox = document.getElementById('progress-result');
          resultBox.hidden = false;
          resultBox.replaceChildren(document.createTextNode('Audit complete. '), makeAuditLink(`/results/${encodeURIComponent(auditId)}`, 'View assessment'), document.createTextNode('  ·  '), makeAuditLink(`/reports/${encodeURIComponent(auditId)}/global`, 'Open comparative report'));
          finished = true;
        } else if (job.status === 'failed') {
          throw new Error(job.error || 'The audit could not be completed.');
        } else {
          await new Promise(resolve => window.setTimeout(resolve, 850));
        }
      }
    }

    function renderCompletedSites(results) {
      const list = document.getElementById('completed-sites');
      list.replaceChildren();
      results.forEach(result => {
        const row = document.createElement('div');
        row.className = 'progress-site';
        const site = document.createElement('span');
        site.textContent = result.initial_url || 'Website';
        const state = document.createElement('span');
        state.className = `status-badge ${result.error ? 'status-fail' : result.score !== null && result.score >= 80 ? 'status-pass' : 'status-warning'}`;
        state.textContent = result.error ? 'UNREACHABLE' : result.score === null ? 'NO SCORE' : `${Math.round(result.score)}/100`;
        row.append(site, state);
        list.append(row);
      });
    }

    function makeAuditLink(href, label) {
      const link = document.createElement('a');
      link.href = href;
      link.textContent = label;
      if (label === 'Open comparative report') { link.target = '_blank'; link.rel = 'noopener'; }
      return link;
    }
  }

})();
