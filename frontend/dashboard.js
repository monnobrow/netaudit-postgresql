requireLogin();
renderHeader('dashboard.html');

function showRules(rules) {
    const chart = document.getElementById('overviewRules');
    chart.replaceChildren();
    if (rules.length === 0) {
        const message = document.createElement('p');
        message.className = 'empty-state';
        message.textContent = 'Срабатываний пока нет';
        chart.appendChild(message);
        return;
    }

    const maximum = Math.max(...rules.map(rule => rule.count));
    for (const rule of rules) {
        const row = document.createElement('div');
        row.className = 'rule-row';
        const code = document.createElement('span');
        code.textContent = rule.code;
        const track = document.createElement('div');
        track.className = 'rule-track';
        track.setAttribute('aria-hidden', 'true');
        const fill = document.createElement('div');
        fill.style.width = rule.count / maximum * 100 + '%';
        track.appendChild(fill);
        const count = document.createElement('b');
        count.textContent = rule.count;
        row.append(code, track, count);
        chart.appendChild(row);
    }
}

function showConfigs(records) {
    const table = document.getElementById('overviewConfigsTable');
    table.replaceChildren();
    if (records.length === 0) {
        const cell = table.insertRow().insertCell();
        cell.colSpan = 5;
        cell.className = 'empty-state';
        cell.textContent = 'Проблем конфигурации пока нет';
        return;
    }

    for (const record of records) {
        const row = table.insertRow();
        for (const value of [record.device_name, record.dst_ip, record.rule, record.threat_description]) {
            row.insertCell().textContent = value || '—';
        }
        row.insertCell().appendChild(severityBadge(record.severity));
    }
}

async function loadOverview() {
    try {
        const stats = await api('/api/stats');
        for (const [id, value] of Object.entries({
            statRecords: stats.records,
            statEvents: stats.events,
            statConfigs: stats.configs,
            statHigh: stats.high,
            overviewEvents: stats.events,
            overviewConfigs: stats.configs
        })) {
            document.getElementById(id).textContent = value;
        }
        if (stats.records > 0) {
            document.getElementById('overviewComposition').hidden = false;
            document.getElementById('overviewEventBar').style.width = stats.events / stats.records * 100 + '%';
        }
        showRules(stats.rules);
        showConfigs(stats.recent_configs);
    } catch (error) {
        showMessage(document.getElementById('message'), error.message, true);
    }
}

loadOverview();
