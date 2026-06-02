/**
 * app.js - Shared utilities
 * ==========================
 * Auth check, fetch wrapper, toast, password toggle, sidebar, inactivity timeout.
 */

// ── Auth status check ──────────────────────────────────────────

async function initAuth() {
    try {
        const res = await fetch('/api/auth/status');
        const data = await res.json();
        const path = window.location.pathname;

        if (!data.is_setup && path !== '/setup') {
            window.location.href = '/setup';
        } else if (data.is_setup && !data.is_unlocked &&
                   !['/login', '/setup', '/generator', '/strength', '/encrypt-demo'].includes(path)) {
            window.location.href = '/login';
        }
    } catch (e) {
        console.error('Auth check failed:', e);
    }
}

/** Fetch wrapper that handles 401s */
async function apiFetch(url, options = {}) {
    const defaults = {
        headers: { 'Content-Type': 'application/json' },
    };
    const merged = {
        ...defaults,
        ...options,
        headers: { ...defaults.headers, ...options.headers },
    };

    const res = await fetch(url, merged);
    if (res.status === 401) {
        showToast('Session expired. Redirecting...', 'error');
        setTimeout(() => window.location.href = '/login', 1500);
        throw new Error('Unauthorized');
    }
    return res;
}


// ── Toast Notifications ────────────────────────────────────────

function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(40px)';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}


// ── Password Toggle ────────────────────────────────────────────

document.addEventListener('click', (e) => {
    if (e.target.classList.contains('toggle-password') ||
        e.target.closest('.toggle-password')) {
        const btn = e.target.classList.contains('toggle-password')
            ? e.target : e.target.closest('.toggle-password');
        const input = document.getElementById(btn.dataset.target);
        if (input) {
            const isPassword = input.type === 'password';
            input.type = isPassword ? 'text' : 'password';
            btn.textContent = isPassword ? 'Hide' : 'Show';
        }
    }
});


// ── Sidebar Navigation ─────────────────────────────────────────

function setActivePage(page) {
    document.querySelectorAll('.sidebar-nav a').forEach(a => {
        a.classList.toggle('active', a.dataset.page === page);
    });
}

// Mobile sidebar toggle
const hamburger = document.getElementById('hamburger-btn');
const sidebar = document.getElementById('sidebar');
const overlay = document.getElementById('sidebar-overlay');

if (hamburger) {
    hamburger.addEventListener('click', () => {
        sidebar.classList.toggle('open');
        overlay.classList.toggle('open');
    });
}
if (overlay) {
    overlay.addEventListener('click', () => {
        sidebar.classList.remove('open');
        overlay.classList.remove('open');
    });
}


// ── Logout ─────────────────────────────────────────────────────

const logoutBtn = document.getElementById('btn-logout');
if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
        try {
            await fetch('/api/logout', { method: 'POST' });
            showToast('Vault locked.', 'success');
            setTimeout(() => window.location.href = '/login', 500);
        } catch (e) {
            window.location.href = '/login';
        }
    });
}


// ── Inactivity Timeout (5 min) ─────────────────────────────────

let inactivityTimer;
const TIMEOUT_MS = 5 * 60 * 1000;

function resetInactivityTimer() {
    clearTimeout(inactivityTimer);
    inactivityTimer = setTimeout(async () => {
        try { await fetch('/api/logout', { method: 'POST' }); } catch (e) {}
        showToast('Session timed out.', 'warning');
        setTimeout(() => window.location.href = '/login', 2000);
    }, TIMEOUT_MS);
}

['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(ev => {
    document.addEventListener(ev, resetInactivityTimer, { passive: true });
});
resetInactivityTimer();


// ── Confirm Dialog ─────────────────────────────────────────────

let confirmCallback = null;

function showConfirm(title, message, onConfirm) {
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-message').textContent = message;
    confirmCallback = onConfirm;
    document.getElementById('confirm-overlay').classList.add('active');
}

const confirmOk = document.getElementById('confirm-ok');
const confirmCancel = document.getElementById('confirm-cancel');

if (confirmOk) {
    confirmOk.addEventListener('click', () => {
        document.getElementById('confirm-overlay').classList.remove('active');
        if (confirmCallback) confirmCallback();
        confirmCallback = null;
    });
}
if (confirmCancel) {
    confirmCancel.addEventListener('click', () => {
        document.getElementById('confirm-overlay').classList.remove('active');
        confirmCallback = null;
    });
}


// ── Helpers ────────────────────────────────────────────────────

function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function formatDate(isoStr) {
    if (!isoStr) return '-';
    const d = new Date(isoStr);
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function getStrengthColor(label) {
    const colors = {
        'Very Weak': '#e74c3c', 'Weak': '#e74c3c',
        'Fair': '#f39c12', 'Strong': '#4ecca3', 'Very Strong': '#00ADB5',
    };
    return colors[label] || '#b0b8c4';
}

function getStrengthClass(label) {
    return (label || '').toLowerCase().replace(' ', '-');
}


// ── Init ───────────────────────────────────────────────────────
initAuth();
