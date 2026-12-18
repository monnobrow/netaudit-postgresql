const TOKEN_KEY = 'netaudit_token';

function getToken() {
    return sessionStorage.getItem(TOKEN_KEY);
}

// После выхода или смены аккаунта не показываем сохранённую браузером страницу.
window.addEventListener('pageshow', event => {
    if (event.persisted) location.reload();
});

function requireLogin() {
    if (!getToken()) {
        location.href = 'login.html';
    }
}

async function api(path, options = {}) {
    const headers = options.headers || {};
    if (getToken()) {
        headers['Authorization'] = 'Bearer ' + getToken();
    }
    if (options.body && !(options.body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify(options.body);
    }
    options.headers = headers;
    const response = await fetch(path, options);
    let data = {};
    try {
        data = await response.json();
    } catch (error) {
        data = {};
    }
    if (response.status === 401 && path !== '/api/auth/login') {
        sessionStorage.removeItem(TOKEN_KEY);
        location.href = 'login.html';
        throw new Error('Требуется вход');
    }
    if (!response.ok) {
        throw new Error(data.error || 'Ошибка сервера');
    }
    return data;
}

async function logout() {
    try {
        await api('/api/auth/logout', { method: 'POST' });
    } finally {
        sessionStorage.removeItem(TOKEN_KEY);
        location.href = 'login.html';
    }
}

function renderHeader(active) {
    const pages = [
        ['dashboard.html', 'Обзор'],
        ['import.html', 'Импорт данных'],
        ['records.html', 'Записи'],
        ['analysis.html', 'Анализ по IP'],
        ['threats.html', 'Реестр угроз'],
    ];
    const sidebar = document.createElement('aside');
    sidebar.className = 'sidebar';

    const logo = document.createElement('a');
    logo.className = 'logo';
    logo.href = 'dashboard.html';
    logo.textContent = 'NetAudit';
    sidebar.appendChild(logo);

    const nav = document.createElement('nav');
    nav.setAttribute('aria-label', 'Разделы NetAudit');
    for (const [href, title] of pages) {
        const item = document.createElement('a');
        item.textContent = title;
        item.href = href;
        if (href === active) {
            item.className = 'active';
            item.setAttribute('aria-current', 'page');
        }
        nav.appendChild(item);
    }
    sidebar.appendChild(nav);
    document.body.classList.add('app-layout');
    document.body.prepend(sidebar);

    const bar = document.createElement('div');
    bar.className = 'page-bar';
    const caption = document.createElement('b');
    caption.textContent = active === 'dashboard.html' ? 'Результаты проверки' : 'NetAudit';
    const exit = document.createElement('button');
    exit.type = 'button';
    exit.className = 'text-button';
    exit.textContent = 'Выйти';
    exit.onclick = logout;
    bar.append(caption, exit);
    document.querySelector('main').prepend(bar);
}

function showMessage(element, text, isError) {
    element.textContent = text;
    element.className = 'message ' + (isError ? 'error' : 'ok');
    element.hidden = false;
}

function formatTime(timestamp) {
    if (!timestamp) {
        return '';
    }
    return new Date(timestamp * 1000).toLocaleString('ru-RU', { timeZone: 'UTC' });
}

function severityBadge(severity) {
    const badge = document.createElement('span');
    badge.className = 'severity sev-' + severity;
    badge.textContent = severity;
    return badge;
}

function recordDescription(record) {
    return record.threat_description || (record.parameter + ' ' + record.value).trim();
}
