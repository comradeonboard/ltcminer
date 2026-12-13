/*
 * Page-style navigation for the miner. Each section has a data-page name and
 * a URL like #/shares. Switching pages only shows a different section; the
 * app.js module, mining loop, log, and shares stay loaded and keep running.
 */

const DEFAULT_PAGE = 'miner';
const TITLES = {
  miner: 'Miner',
  network: 'Network',
  earnings: 'Earnings',
  planner: 'Planner',
  header: 'Block header',
  shares: 'Shares',
  log: 'Log',
  about: 'How it works',
};

const sections = Array.from(document.querySelectorAll('main > section[data-page]'));
const links = Array.from(document.querySelectorAll('[data-nav]'));
const menu = document.querySelector('#menu');
const button = document.querySelector('#menu-btn');
const baseTitle = document.title;

function currentPage() {
  const raw = location.hash.replace(/^#\/?/, '').trim();
  return sections.some((section) => section.dataset.page === raw) ? raw : DEFAULT_PAGE;
}

function render() {
  const page = currentPage();
  for (const section of sections) {
    section.classList.toggle('is-active', section.dataset.page === page);
  }
  for (const link of links) {
    const active = link.dataset.nav === page;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  document.body.dataset.page = page;
  document.title = TITLES[page] ? `${TITLES[page]} - ${baseTitle}` : baseTitle;
}

function closeMenu() {
  if (!menu || !button) return;
  menu.classList.add('hidden');
  button.setAttribute('aria-expanded', 'false');
}

if (button && menu) {
  button.addEventListener('click', (event) => {
    event.stopPropagation();
    const opening = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !opening);
    button.setAttribute('aria-expanded', String(opening));
  });

  menu.addEventListener('click', (event) => {
    if (event.target.closest('a')) closeMenu();
  });

  document.addEventListener('click', (event) => {
    if (!menu.contains(event.target) && !button.contains(event.target)) closeMenu();
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeMenu();
  });
}

window.addEventListener('hashchange', () => {
  render();
  window.scrollTo(0, 0);
});
render();
