(function () {
  'use strict';

  var root = document.getElementById('rfop-app');
  if (!root) {
    return;
  }

  var csrfToken = root.dataset.csrf;
  var scanUrl = root.dataset.scanUrl;
  var repairUrl = root.dataset.repairUrl;
  var historyUrl = root.dataset.historyUrl;

  var state = {
    scanId: null,
    filter: 'all',
    offset: 0,
    pageSize: 50,
    loadedIssues: [],
    selected: new Set(),
    repairing: false,
    pollTimer: null,
  };

  function el(id) { return document.getElementById(id); }

  function showView(name) {
    document.querySelectorAll('.rfop-view').forEach(function (v) {
      v.classList.toggle('rfop-view--active', v.id === 'rfop-view-' + name);
    });
  }

  function toast(message, kind) {
    var t = el('rfop-toast');
    t.textContent = message;
    t.hidden = false;
    t.className = 'rfop-toast' + (kind ? ' rfop-toast--' + kind : '');
    window.clearTimeout(toast._timer);
    toast._timer = window.setTimeout(function () { t.hidden = true; }, 4500);
  }

  function api(url, payload) {
    return fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Rfop-Token': csrfToken,
      },
      credentials: 'same-origin',
      body: JSON.stringify(payload || {}),
    }).then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok || !data.ok) {
          throw new Error((data && data.error) || 'Request failed.');
        }
        return data;
      });
    });
  }

  // ---------------------------------------------------------------------
  // Scan flow
  // ---------------------------------------------------------------------

  function startScan() {
    resetResults();
    showView('scan');
    el('rfop-scan-status').textContent = 'Starting scan…';
    el('rfop-progress-bar').parentElement.classList.remove('rfop-progress--done');

    api(scanUrl, { action: 'start' })
      .then(function (data) {
        state.scanId = data.scanId;
        pollScan();
      })
      .catch(function (err) {
        toast(err.message, 'error');
        showView('home');
      });
  }

  function pollScan() {
    api(scanUrl, { action: 'continue', scanId: state.scanId })
      .then(function (data) {
        renderScanProgress(data.progress);
        if (data.progress.status === 'running') {
          state.pollTimer = window.setTimeout(pollScan, 150);
        } else {
          onScanComplete();
        }
      })
      .catch(function (err) {
        toast(err.message, 'error');
        showView('home');
      });
  }

  function renderScanProgress(p) {
    el('rfop-stat-scanned').textContent = p.scanned.toLocaleString();
    el('rfop-stat-ownership').textContent = p.ownershipIssues.toLocaleString();
    el('rfop-stat-permission').textContent = p.permissionIssues.toLocaleString();
    el('rfop-stat-healthy').textContent = p.healthy.toLocaleString();
    el('rfop-scan-status').textContent = 'Scanning… ' + p.scanned.toLocaleString() + ' items checked so far.';
  }

  function onScanComplete() {
    el('rfop-progress-bar').parentElement.classList.add('rfop-progress--done');
    el('rfop-scan-status').textContent = 'Scan complete.';
    window.setTimeout(function () {
      showView('results');
      loadPresets();
      resetResults(true);
      loadIssues(true);
      refreshSummaryFromLastProgress();
      el('rfop-repair-all').disabled = !lastProgress || (lastProgress.ownershipIssues + lastProgress.permissionIssues) === 0;
    }, 400);
  }

  var lastProgress = null;
  var origRenderScanProgress = renderScanProgress;
  renderScanProgress = function (p) { lastProgress = p; origRenderScanProgress(p); };

  function refreshSummaryFromLastProgress() {
    if (!lastProgress) { return; }
    el('rfop-summary-ownership').textContent = lastProgress.ownershipIssues.toLocaleString();
    el('rfop-summary-permission').textContent = lastProgress.permissionIssues.toLocaleString();
    el('rfop-summary-healthy').textContent = lastProgress.healthy.toLocaleString();
  }

  function cancelScan() {
    window.clearTimeout(state.pollTimer);
    showView('home');
  }

  // ---------------------------------------------------------------------
  // Results / issue list
  // ---------------------------------------------------------------------

  function resetResults(keepScanId) {
    if (!keepScanId) { state.scanId = null; }
    state.offset = 0;
    state.loadedIssues = [];
    state.selected.clear();
    el('rfop-issue-list').innerHTML = '';
    el('rfop-load-more').hidden = true;
    updateRepairSelectedButton();
  }

  function loadIssues(initial) {
    var type = state.filter === 'all' ? null : state.filter;
    api(scanUrl, { action: 'issues', scanId: state.scanId, offset: state.offset, limit: state.pageSize, type: type })
      .then(function (data) {
        var issues = data.issues || [];
        state.loadedIssues = state.loadedIssues.concat(issues);
        renderIssues(issues, initial);
        state.offset += issues.length;
        el('rfop-load-more').hidden = issues.length < state.pageSize;
        el('rfop-issue-empty').hidden = state.loadedIssues.length !== 0;
      })
      .catch(function (err) { toast(err.message, 'error'); });
  }

  function renderIssues(issues, replace) {
    var list = el('rfop-issue-list');
    if (replace) { list.innerHTML = ''; }

    issues.forEach(function (issue) {
      var row = document.createElement('div');
      row.className = 'rfop-issue';
      row.dataset.id = issue.id;
      row.dataset.key = issue.type + '\u0000' + issue.path;
      row.setAttribute('role', 'listitem');

      var checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.className = 'rfop-issue__checkbox';
      checkbox.addEventListener('change', function () {
        if (checkbox.checked) { state.selected.add(issue.id); } else { state.selected.delete(issue.id); }
        updateRepairSelectedButton();
      });

      var body = document.createElement('div');
      body.className = 'rfop-issue__body';

      var badge = document.createElement('span');
      badge.className = 'rfop-badge rfop-badge--' + issue.type;
      badge.textContent = issue.type === 'ownership' ? 'Ownership' : 'Permission';

      var path = document.createElement('div');
      path.className = 'rfop-issue__path';
      path.textContent = issue.path;

      var detail = document.createElement('div');
      detail.className = 'rfop-issue__detail';
      detail.appendChild(badge);
      if (issue.type === 'ownership') {
        detail.appendChild(document.createTextNode(
          'Owner ' + (issue.currentOwner || '?') + ' → ' + issue.expectedOwner
        ));
      } else {
        detail.appendChild(document.createTextNode(
          'Mode ' + issue.currentMode + ' → ' + issue.expectedMode
        ));
      }

      body.appendChild(path);
      body.appendChild(detail);

      var actions = document.createElement('div');
      actions.className = 'rfop-issue__actions';
      var repairBtn = document.createElement('button');
      repairBtn.type = 'button';
      repairBtn.className = 'rfop-btn rfop-btn--secondary rfop-btn--sm';
      repairBtn.textContent = 'Repair';
      repairBtn.addEventListener('click', function () { repairIds([issue.id], row); });
      actions.appendChild(repairBtn);

      row.appendChild(checkbox);
      row.appendChild(body);
      row.appendChild(actions);
      list.appendChild(row);
    });
  }

  function updateRepairSelectedButton() {
    var btn = el('rfop-repair-selected');
    btn.disabled = state.selected.size === 0;
    btn.textContent = state.selected.size > 0
      ? 'Repair Selected (' + state.selected.size + ')'
      : 'Repair Selected';
  }

  function markRowResult(row, ok) {
    if (!row) { return; }
    var actions = row.querySelector('.rfop-issue__actions');
    actions.innerHTML = '';
    var status = document.createElement('span');
    status.className = 'rfop-issue__status ' + (ok ? 'rfop-issue__status--ok' : 'rfop-issue__status--error');
    status.textContent = ok ? '✓ Repaired' : '✗ Failed';
    actions.appendChild(status);
    if (ok) { row.style.opacity = '.55'; }
  }

  // ---------------------------------------------------------------------
  // Repair actions
  // ---------------------------------------------------------------------

  function repairIds(ids, singleRow) {
    if (state.repairing || ids.length === 0) { return; }
    state.repairing = true;

    api(repairUrl, { scanId: state.scanId, mode: 'selected', ids: ids })
      .then(function (data) {
        // Match results to rows by type and path: the worker reorders items
        // (ownership before permission), so positions do not line up.
        var outcome = {};
        (data.items || []).forEach(function (item) { outcome[item.type + '\u0000' + item.path] = !!item.ok; });
        ids.forEach(function (id) {
          var row = singleRow || document.querySelector('.rfop-issue[data-id="' + cssEscape(id) + '"]');
          markRowResult(row, !!(row && outcome[row.dataset.key]));
          state.selected.delete(id);
        });

        toast(data.repaired + ' item(s) repaired' + (data.failed ? ', ' + data.failed + ' failed' : '') + '.', data.failed ? 'error' : 'success');
        updateRepairSelectedButton();
        refreshSummaryCounters(data);
      })
      .catch(function (err) {
        toast('Unable to repair ownership or permissions. Please contact your hosting provider if this continues.', 'error');
      })
      .finally(function () {
        state.repairing = false;
      });
  }

  function refreshSummaryCounters(result) {
    var ownershipEl = el('rfop-summary-ownership');
    var permissionEl = el('rfop-summary-permission');
    var healthyEl = el('rfop-summary-healthy');
    var ownership = parseInt(ownershipEl.textContent.replace(/,/g, ''), 10) || 0;
    var permission = parseInt(permissionEl.textContent.replace(/,/g, ''), 10) || 0;
    var healthy = parseInt(healthyEl.textContent.replace(/,/g, ''), 10) || 0;

    var healedPaths = {};
    (result.items || []).forEach(function (item) {
      if (!item.ok) { return; }
      if (item.type === 'ownership' && ownership > 0) { ownership--; }
      if (item.type === 'permission' && permission > 0) { permission--; }
      healedPaths[item.path] = true; // one entry can have both kinds of issue
    });
    healthy += Object.keys(healedPaths).length;

    ownershipEl.textContent = ownership.toLocaleString();
    permissionEl.textContent = permission.toLocaleString();
    healthyEl.textContent = healthy.toLocaleString();
  }

  function repairSelected() {
    repairIds(Array.from(state.selected));
  }

  function repairAll() {
    if (state.repairing) { return; }
    var btn = el('rfop-repair-all');
    btn.disabled = true;
    var originalText = btn.textContent;

    var batchSize = 100;
    var totalRepaired = 0;
    var totalFailed = 0;

    // "Repair All" makes one full pass over the scan's logged issues,
    // batchSize at a time, so a single HTTP request never has to touch an
    // unbounded number of files.
    function step(offset) {
      api(repairUrl, { scanId: state.scanId, mode: 'batch', offset: offset, limit: batchSize })
        .then(function (data) {
          var count = (data.items || []).length;
          totalRepaired += data.repaired || 0;
          totalFailed += data.failed || 0;

          if (count === 0) {
            btn.disabled = false;
            btn.textContent = originalText;
            toast(totalRepaired + ' item(s) repaired' + (totalFailed ? ', ' + totalFailed + ' failed' : '') + '. Checking again…', totalFailed ? 'error' : 'success');
            // The scan log still lists what was found before the repair, so
            // scan again to show the account as it is now.
            startScan();
            return;
          }

          refreshSummaryCounters(data);
          btn.textContent = 'Repairing… (' + (offset + count) + ' processed)';
          step(offset + count);
        })
        .catch(function () {
          btn.disabled = false;
          btn.textContent = originalText;
          toast('Repair stopped due to an error. Please try again.', 'error');
        });
    }

    step(0);
  }

  function cssEscape(value) {
    return window.CSS && CSS.escape ? CSS.escape(value) : value.replace(/[^a-zA-Z0-9_-]/g, '');
  }

  // ---------------------------------------------------------------------
  // Presets & history
  // ---------------------------------------------------------------------

  function loadPresets() {
    api(scanUrl, { action: 'presets' })
      .then(function (data) {
        var container = el('rfop-presets');
        container.innerHTML = '';
        if (!data.detected || data.detected.length === 0) {
          container.innerHTML = '<p class="rfop-muted">No known framework detected in public_html.</p>';
          return;
        }
        data.detected.forEach(function (key) {
          var info = data.available[key];
          var tag = document.createElement('span');
          tag.className = 'rfop-preset-tag';
          tag.textContent = info.label;
          container.appendChild(tag);
        });
      })
      .catch(function () { /* presets are informational only */ });
  }

  function loadHistory() {
    fetch(historyUrl + '?limit=10', { credentials: 'same-origin' })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        var container = el('rfop-history');
        if (!data.ok || !data.history || data.history.length === 0) {
          container.innerHTML = '<p class="rfop-muted">No scans yet. Run your first scan above.</p>';
          return;
        }
        var rows = data.history.map(function (h) {
          var date = new Date(h.date);
          return '<tr>' +
            '<td>' + date.toLocaleString() + '</td>' +
            '<td>' + h.filesRepaired + '</td>' +
            '<td>' + h.durationSeconds + 's</td>' +
            '<td><span class="rfop-status-pill rfop-status-pill--' + h.status + '">' + h.status + '</span></td>' +
            '</tr>';
        }).join('');
        container.innerHTML = '<table><thead><tr><th>Date</th><th>Files repaired</th><th>Duration</th><th>Status</th></tr></thead><tbody>' + rows + '</tbody></table>';
      })
      .catch(function () {
        el('rfop-history').innerHTML = '<p class="rfop-muted">Unable to load history right now.</p>';
      });
  }

  // ---------------------------------------------------------------------
  // Wiring
  // ---------------------------------------------------------------------

  el('rfop-scan-btn').addEventListener('click', startScan);
  el('rfop-cancel-scan').addEventListener('click', cancelScan);
  el('rfop-rescan').addEventListener('click', startScan);
  el('rfop-repair-selected').addEventListener('click', repairSelected);
  el('rfop-repair-all').addEventListener('click', repairAll);

  el('rfop-load-more').addEventListener('click', function () { loadIssues(false); });

  document.querySelectorAll('.rfop-chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      document.querySelectorAll('.rfop-chip').forEach(function (c) { c.classList.remove('rfop-chip--active'); });
      chip.classList.add('rfop-chip--active');
      state.filter = chip.dataset.filter;
      resetResults(true);
      loadIssues(true);
    });
  });

  loadHistory();
})();
