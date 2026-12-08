/* site.js – Surya Abadi Printing */

(function () {
  'use strict';

  // --- Navbar scroll effect ---
  const nav = document.getElementById('mainNavbar');
  if (nav) {
    const onScroll = () => nav.classList.toggle('scrolled', window.scrollY > 60);
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  // --- Back to top button ---
  const btn = document.getElementById('backTop');
  if (btn) {
    window.addEventListener('scroll', () => btn.classList.toggle('show', window.scrollY > 400), { passive: true });
    btn.addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));
  }

  // --- Smooth scroll for anchor links ---
  document.querySelectorAll('a[href^="#"]').forEach(link => {
    link.addEventListener('click', function (e) {
      const href = this.getAttribute('href');
      if (!href || href === '#') return;
      const target = document.querySelector(href);
      if (!target) return;
      e.preventDefault();
      const offset = (nav ? nav.offsetHeight : 70) + 8;
      window.scrollTo({ top: target.getBoundingClientRect().top + window.scrollY - offset, behavior: 'smooth' });
      // Close mobile navbar if open
      const navCollapse = document.getElementById('navMenu');
      if (navCollapse && navCollapse.classList.contains('show') && typeof bootstrap !== 'undefined') {
        const bsCollapse = bootstrap.Collapse.getInstance(navCollapse);
        if (bsCollapse) bsCollapse.hide();
      }
    });
  });

  // --- Unified GA4 / Google Ads Engagement Event Tracking ---
  document.addEventListener('click', function (e) {
    const link = e.target.closest('a[href]');
    if (!link || typeof gtag !== 'function') return;
    const href = link.getAttribute('href') || '';
    const customTrack = link.dataset.track;
    if (customTrack) {
      gtag('event', customTrack, { event_category: 'engagement', page_path: location.pathname });
    } else if (href.includes('wa.me/')) {
      gtag('event', 'whatsapp_click', { event_category: 'engagement', page_path: location.pathname });
    } else if (href.startsWith('tel:')) {
      gtag('event', 'phone_click', { event_category: 'engagement', page_path: location.pathname });
    }
  });
})();
