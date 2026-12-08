/* admin.js – Surya Abadi Printing Admin Panel */

(function () {
  'use strict';

  // --- Sidebar toggle (mobile) ---
  const toggle  = document.getElementById('sbToggle');
  const sidebar = document.getElementById('adminSidebar');
  const overlay = document.getElementById('sbOverlay');

  if (toggle && sidebar) {
    toggle.addEventListener('click', () => {
      sidebar.classList.toggle('open');
      if (overlay) overlay.classList.toggle('show');
    });
  }
  if (overlay) {
    overlay.addEventListener('click', () => {
      sidebar.classList.remove('open');
      overlay.classList.remove('show');
    });
  }

  // --- Auto-dismiss flash messages ---
  document.querySelectorAll('.alert-dismissible').forEach(el => {
    setTimeout(() => {
      const bsAlert = bootstrap.Alert.getOrCreateInstance(el);
      if (bsAlert) bsAlert.close();
    }, 4000);
  });

})();
