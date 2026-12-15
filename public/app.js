async function request(path, { method = 'GET', body, csrf } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrf) headers['X-CSRF-Token'] = csrf;
  let response;
  try {
    response = await fetch(path, { method, headers, body: JSON.stringify(body), cache: 'no-store',
      credentials: 'same-origin', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(15000) });
  } catch {
    throw new Error('Не удалось связаться с сервером. Попробуйте ещё раз.');
  }
  if (response.status === 204) return;
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error ?? 'Запрос не выполнен. Попробуйте ещё раз.');
    error.status = response.status;
    throw error;
  }
  return data;
}

function show(element, message, error = false) {
  element.textContent = message;
  element.classList.toggle('error', error);
  element.hidden = false;
}

function bindForm(id, feedbackId, submit) {
  const form = document.getElementById(id);
  if (!form) return;
  const feedback = document.getElementById(feedbackId);
  const button = form.querySelector('button[type="submit"]');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    feedback.hidden = true;
    try {
      await submit(form, Object.fromEntries(new FormData(form)), feedback);
    } catch (error) {
      show(feedback, error.message, true);
      if (id === 'login-form') form.elements.code.value = '';
    } finally {
      button.disabled = false;
    }
  });
}

const bookingReady = performance.now() + 1500;
bindForm('booking-form', 'booking-feedback', async (form, { csrf_token: csrf, ...fields }, feedback) => {
  const wait = bookingReady - performance.now();
  if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
  const result = await request('/api/bookings', { method: 'POST', csrf, body: {
    ...fields, email: fields.email.trim(), guests: Number(fields.guests), consent: fields.consent === 'on',
  } });
  form.reset();
  show(feedback, `Заявка отправлена. Номер ${result.id.toUpperCase()}.`);
  feedback.focus();
});

bindForm('login-form', 'login-feedback', async (form, { csrf_token: csrf, ...fields }) => {
  await request('/api/admin/login', { method: 'POST', csrf, body: fields });
  form.reset();
  location.replace('/admin');
});

const dashboard = document.getElementById('dashboard');
if (dashboard) {
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  initDashboard(dashboard);
}

function element(tag, value) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  return node;
}

function initDashboard(root) {
  const csrf = root.dataset.csrf;
  const list = document.getElementById('bookings-list');
  const filter = document.getElementById('status-filter');
  const feedback = document.getElementById('admin-feedback');
  const pagination = document.getElementById('pagination');
  const previous = document.getElementById('previous');
  const next = document.getElementById('next');
  const logout = document.getElementById('logout');
  const revoke = document.getElementById('revoke-sessions');
  const statuses = { new: 'Новая', confirmed: 'Подтверждена', declined: 'Отклонена' };
  const date = new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' });
  let page = 1;
  let revision = 0;
  let sessionTimer;
  const contactTimers = new Set();
  let closed = false;
  const channel = 'BroadcastChannel' in window ? new BroadcastChannel('forma-admin') : null;

  const dialog = document.getElementById('action-dialog');
  const confirmation = dialog.querySelector('input');
  let pendingAction = false;

  async function askForCode(description) {
    if (pendingAction || closed || document.hidden) return;
    const current = revision;
    pendingAction = true;
    try {
      dialog.returnValue = '';
      document.getElementById('action-description').textContent = description;
      dialog.showModal();
      await new Promise(resolve => dialog.addEventListener('close', resolve, { once: true }));
      if (dialog.returnValue === 'approve' && !closed && current === revision && !document.hidden) {
        return confirmation.value;
      }
    } finally {
      confirmation.value = '';
      pendingAction = false;
    }
  }

  function clearPanel() {
    if (dialog.open) dialog.close('cancel');
    confirmation.value = '';
    document.getElementById('password-form').reset();
    revision++;
    clearTimeout(sessionTimer);
    for (const timer of contactTimers) clearTimeout(timer);
    contactTimers.clear();
    list.replaceChildren();
    feedback.hidden = true;
    pagination.hidden = true;
    for (const count of root.querySelectorAll('dd')) count.textContent = '—';
  }

  function endSession() {
    if (closed) return;
    closed = true;
    clearPanel();
    root.replaceChildren();
    location.replace('/admin');
  }

  function scheduleCheck(remainingMs) {
    clearTimeout(sessionTimer);
    sessionTimer = setTimeout(remainingMs <= 60000 ? endSession : checkSession, Math.min(60000, remainingMs));
  }

  async function checkSession() {
    if (closed || document.hidden) return;
    const current = revision;
    try {
      const session = await request('/api/admin/session');
      if (closed || current !== revision) return;
      if (session.csrf !== csrf || !session.remainingMs) return endSession();
      scheduleCheck(session.remainingMs);
    } catch (error) {
      if (closed || current !== revision) return;
      clearPanel();
      report(error);
    }
  }

  channel?.addEventListener('message', event => {
    if (event.data === 'logout') endSession();
  });
  bindForm('password-form', 'password-feedback', async (form, fields) => {
    await request('/api/admin/password', { method: 'POST', csrf, body: fields });
    form.reset();
    channel?.postMessage('logout');
    endSession();
  });
  revoke.addEventListener('click', async () => {
    revoke.disabled = true;
    try {
      await request('/api/admin/sessions/revoke', { method: 'POST', csrf });
      channel?.postMessage('logout');
      endSession();
    } catch (error) {
      report(error);
      revoke.disabled = false;
    }
  });
  window.addEventListener('pagehide', clearPanel);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearPanel();
    else load().catch(report);
  });

  function report(error) {
    if (error.status === 401 || error.status === 403) return endSession();
    if (!closed && !document.hidden) show(feedback, error.message, true);
  }

  function contactControl(record, offline) {
    const contact = element('div');
    const button = element('button', offline ? 'Скачать контакты' : 'Показать контакты');
    button.className = 'button secondary';
    button.type = 'button';
    const details = element('div');
    details.setAttribute('aria-live', 'polite');
    contact.append(button, details);
    if (offline) contact.append(element('p', 'Зашифрованный файл для открытия на своём компьютере.'));
    let timer;
    function conceal() {
      clearTimeout(timer);
      contactTimers.delete(timer);
      details.replaceChildren();
      button.textContent = 'Показать контакты';
    }
    button.addEventListener('click', async () => {
      if (details.childElementCount) return conceal();
      const current = revision;
      button.disabled = true;
      feedback.hidden = true;
      try {
        const code = await askForCode(`Получить контакты заявки № ${record.id.toUpperCase()} · ${record.workshop}`);
        if (!code) return;
        const data = await request(`/api/admin/bookings/${record.id}/contact`, {
          method: 'POST', csrf, body: { version: record.version, code },
        });
        if (closed || current !== revision || document.hidden || !contact.isConnected) return;
        if (offline) {
          if (!data.envelope) throw new Error('Не удалось получить зашифрованные контакты.');
          const age = data.envelope.startsWith('-----BEGIN AGE ENCRYPTED FILE-----');
          const link = element('a');
          const type = age ? 'application/octet-stream' : 'application/jose';
          link.href = URL.createObjectURL(new Blob([data.envelope], { type }));
          link.download = `contact-${record.id}.${age ? 'age' : 'jwe'}`;
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 5000);
          return;
        }
        details.append(element('h2', data.name), element('p', data.email));
        if (data.comment) {
          const comment = element('p', data.comment);
          comment.className = 'booking-comment';
          details.append(comment);
        }
        button.textContent = 'Скрыть контакты';
        timer = setTimeout(conceal, 60000);
        contactTimers.add(timer);
      } catch (error) {
        if (error.status === 403) {
          show(feedback, error.message, true);
          return;
        }
        if (error.status === 409) await load().catch(report);
        report(error);
      } finally {
        button.disabled = false;
      }
    });
    return contact;
  }

  function bookingCard(record, offline) {
    const article = element('article');
    article.className = 'booking-item';
    const contact = contactControl(record, offline);
    const details = element('div');
    details.append(element('strong', record.workshop), element('p', `Участников: ${record.guests}`),
      element('p', date.format(record.createdAt)), element('p', `№ ${record.id.toUpperCase()}`));
    const form = element('form');
    const select = element('select');
    select.setAttribute('aria-label', `Статус заявки ${record.id}`);
    for (const [status, label] of Object.entries(statuses)) select.add(new Option(label, status, false, status === record.status));
    const save = element('button', 'Сохранить');
    save.type = 'submit';
    save.className = 'button secondary';
    save.disabled = true;
    select.addEventListener('change', () => { save.disabled = select.value === record.status; });
    form.append(select, save);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (save.disabled) return;
      save.disabled = true;
      select.disabled = true;
      feedback.hidden = true;
      try {
        const status = select.value;
        const code = await askForCode(`Заявка № ${record.id.toUpperCase()} · ${record.workshop}. Новый статус «${statuses[status]}».`);
        if (!code) return;
        await request(`/api/admin/bookings/${record.id}`, { method: 'PATCH', csrf,
          body: { status, version: record.version, code } });
        await load();
        if (!closed && !document.hidden) show(feedback, `Статус заявки ${record.id.toUpperCase()} обновлён.`);
      } catch (error) {
        if (error.status === 403) {
          show(feedback, error.message, true);
          return;
        }
        if (error.status === 409) await load().catch(report);
        report(error);
      } finally {
        select.disabled = false;
        save.disabled = select.value === record.status;
      }
    });
    article.append(contact, details, form);
    return article;
  }

  async function load() {
    if (closed || document.hidden) return;
    clearPanel();
    const current = revision;
    const query = new URLSearchParams({ page: String(page) });
    if (filter.value) query.set('status', filter.value);
    let data;
    try {
      data = await request(`/api/admin/bookings?${query}`);
    } catch (error) {
      if (current !== revision) return;
      clearPanel();
      throw error;
    }
    if (current !== revision || document.hidden || closed) return;
    if (!data.remainingMs) return endSession();
    scheduleCheck(data.remainingMs);
    const pages = Math.max(1, Math.ceil(data.total / data.pageSize));
    if (page > pages) {
      page = pages;
      return load();
    }
    for (const status of Object.keys(statuses)) document.getElementById(`count-${status}`).textContent = data.counts[status];
    if (!data.bookings.length) list.replaceChildren(element('p', 'Заявок с таким статусом пока нет.'));
    else {
      const grid = element('div');
      grid.className = 'bookings-grid';
      grid.append(...data.bookings.map(record => bookingCard(record, data.contactMode === 'offline')));
      list.replaceChildren(grid);
    }
    previous.disabled = page <= 1;
    next.disabled = page >= pages;
    pagination.hidden = pages <= 1;
    document.getElementById('page-number').textContent = `${page} из ${pages}`;
  }

  filter.addEventListener('change', () => { page = 1; load().catch(report); });
  function go(offset) {
    page += offset;
    previous.disabled = true;
    next.disabled = true;
    load().catch(report);
  }
  previous.addEventListener('click', () => go(-1));
  next.addEventListener('click', () => go(1));
  logout.addEventListener('click', async () => {
    logout.disabled = true;
    try {
      await request('/api/admin/logout', { method: 'POST', csrf });
      channel?.postMessage('logout');
      endSession();
    } catch (error) {
      report(error);
      logout.disabled = false;
    }
  });
  load().catch(report);
}
