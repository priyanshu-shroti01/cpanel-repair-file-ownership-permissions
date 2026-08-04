<?php

declare(strict_types=1);

require __DIR__ . '/includes/bootstrap.php';

$user = htmlspecialchars($GLOBALS['rfop_user'], ENT_QUOTES, 'UTF-8');
$csrf = htmlspecialchars(rfop_csrf_token(), ENT_QUOTES, 'UTF-8');
$version = htmlspecialchars(RFOP_VERSION, ENT_QUOTES, 'UTF-8');
?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>Repair File Ownership &amp; Permissions</title>
<link rel="stylesheet" href="assets/css/app.css?v=<?= $version ?>">
</head>
<body>
<div id="rfop-app"
     class="rfop"
     data-user="<?= $user ?>"
     data-csrf="<?= $csrf ?>"
     data-scan-url="api/scan.php"
     data-repair-url="api/repair.php"
     data-history-url="api/history.php">

  <header class="rfop-header">
    <div class="rfop-header__brand">
      <svg class="rfop-header__icon" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 2 3 6v6c0 5 3.8 8.7 9 10 5.2-1.3 9-5 9-10V6l-9-4Zm0 2.2 7 3.1v4.7c0 4-3 6.9-7 7.9-4-1-7-3.9-7-7.9V7.3l7-3.1Z"/>
        <path d="m10.9 15.4-3-3 1.4-1.4 1.6 1.6 4.6-4.6 1.4 1.4-6 6Z"/>
      </svg>
      <div>
        <h1>Repair File Ownership &amp; Permissions</h1>
        <p class="rfop-header__by">by Shroti Host</p>
      </div>
    </div>
    <div class="rfop-header__account">Signed in as <strong><?= $user ?></strong></div>
  </header>

  <main class="rfop-main">

    <section id="rfop-view-home" class="rfop-view rfop-view--active">
      <div class="rfop-card rfop-hero">
        <h2>Keep your account&rsquo;s files healthy</h2>
        <p>
          Backups, ZIP extractions, migrations, and Git deployments can leave files
          owned by the wrong user or with unsafe permissions like <code>777</code> or
          <code>666</code>. This tool scans <strong>only your own home directory</strong>
          and lets you repair exactly what&rsquo;s broken &mdash; nothing more.
        </p>
        <button id="rfop-scan-btn" type="button" class="rfop-btn rfop-btn--primary rfop-btn--lg">
          Scan My Account
        </button>
        <p class="rfop-hero__note">Safe by design: repairs never touch anything outside <code>/home/<?= $user ?></code>.</p>
      </div>

      <div class="rfop-card">
        <h3>Framework presets</h3>
        <p class="rfop-muted">Detected automatically from <code>public_html</code>. Jump straight to an app&rsquo;s common writable directories.</p>
        <div id="rfop-presets" class="rfop-presets">
          <p class="rfop-muted">Run a scan to detect installed frameworks.</p>
        </div>
      </div>

      <div class="rfop-card">
        <div class="rfop-card__header">
          <h3>Recent activity</h3>
        </div>
        <div id="rfop-history" class="rfop-history">
          <p class="rfop-muted">Loading history&hellip;</p>
        </div>
      </div>
    </section>

    <section id="rfop-view-scan" class="rfop-view">
      <div class="rfop-card">
        <h2>Scanning your account&hellip;</h2>
        <div class="rfop-progress">
          <div id="rfop-progress-bar" class="rfop-progress__bar"><span></span></div>
        </div>
        <p id="rfop-scan-status" class="rfop-muted">Starting scan&hellip;</p>
        <div class="rfop-stat-row">
          <div class="rfop-stat"><span id="rfop-stat-scanned">0</span><label>Items Scanned</label></div>
          <div class="rfop-stat"><span id="rfop-stat-ownership">0</span><label>Ownership Issues</label></div>
          <div class="rfop-stat"><span id="rfop-stat-permission">0</span><label>Permission Issues</label></div>
          <div class="rfop-stat"><span id="rfop-stat-healthy">0</span><label>Healthy Files</label></div>
        </div>
        <button id="rfop-cancel-scan" type="button" class="rfop-btn rfop-btn--ghost">Cancel</button>
      </div>
    </section>

    <section id="rfop-view-results" class="rfop-view">
      <div class="rfop-card">
        <div class="rfop-summary">
          <div class="rfop-summary__item rfop-summary__item--ownership">
            <span id="rfop-summary-ownership">0</span>
            <label>Ownership Issues</label>
          </div>
          <div class="rfop-summary__item rfop-summary__item--permission">
            <span id="rfop-summary-permission">0</span>
            <label>Permission Issues</label>
          </div>
          <div class="rfop-summary__item rfop-summary__item--healthy">
            <span id="rfop-summary-healthy">0</span>
            <label>Healthy Files</label>
          </div>
        </div>

        <div class="rfop-toolbar">
          <div class="rfop-toolbar__filters">
            <button class="rfop-chip rfop-chip--active" data-filter="all">All</button>
            <button class="rfop-chip" data-filter="ownership">Ownership</button>
            <button class="rfop-chip" data-filter="permission">Permission</button>
          </div>
          <div class="rfop-toolbar__actions">
            <button id="rfop-repair-selected" type="button" class="rfop-btn rfop-btn--secondary" disabled>Repair Selected</button>
            <button id="rfop-repair-all" type="button" class="rfop-btn rfop-btn--primary">Repair All</button>
            <button id="rfop-rescan" type="button" class="rfop-btn rfop-btn--ghost">Scan Again</button>
          </div>
        </div>

        <div id="rfop-issue-list" class="rfop-issue-list" role="list"></div>
        <div id="rfop-issue-empty" class="rfop-empty-state" hidden>
          <p>No issues on this page. Nice and clean.</p>
        </div>
        <button id="rfop-load-more" type="button" class="rfop-btn rfop-btn--ghost" hidden>Load more</button>
      </div>
    </section>

  </main>

  <div id="rfop-toast" class="rfop-toast" role="status" aria-live="polite" hidden></div>
</div>

<script src="assets/js/app.js?v=<?= $version ?>"></script>
</body>
</html>
