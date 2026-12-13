async function request(path, { method = 'GET', body, csrf } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrf) headers['X-CSRF-Token'] = csrf;
  let response;
  try {
    response = await fetch(path, { method, headers, body: JSON.stringify(body), cache: 'no-store', credentials: 'same-origin' });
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

bindForm('booking-form', 'booking-feedback', async (form, fields, feedback) => {
  const result = await request('/api/bookings', { method: 'POST', body: {
    ...fields, email: fields.email.trim(), guests: Number(fields.guests), consent: fields.consent === 'on',
  } });
  form.reset();
  show(feedback, `Заявка отправлена. Номер ${result.id.toUpperCase()}.`);
  feedback.focus();
});

bindForm('login-form', 'login-feedback', async (_form, fields) => {
  await request('/api/admin/login', { method: 'POST', body: fields });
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
  const statuses = { new: 'Новая', confirmed: 'Подтверждена', declined: 'Отклонена' };
  const date = new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' });
  let page = 1;
  let revision = 0;

  function report(error) {
    if (error.status === 401) {
      list.replaceChildren();
      location.replace('/admin');
    }
    else show(feedback, error.message, true);
  }

  function bookingCard(record) {
    const article = element('article');
    article.className = 'booking-item';
    const contact = element('div');
    contact.append(element('h2', record.name), element('p', record.email));
    if (record.comment) {
      const comment = element('p', record.comment);
      comment.className = 'booking-comment';
      contact.append(comment);
    }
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
        await request(`/api/admin/bookings/${record.id}`, { method: 'PATCH', csrf,
          body: { status: select.value, version: record.version } });
        await load();
        show(feedback, `Статус заявки ${record.id.toUpperCase()} обновлён.`);
      } catch (error) {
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
    const current = ++revision;
    const query = new URLSearchParams({ page: String(page) });
    if (filter.value) query.set('status', filter.value);
    const data = await request(`/api/admin/bookings?${query}`);
    if (current !== revision) return;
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
      grid.append(...data.bookings.map(bookingCard));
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
      list.replaceChildren();
      location.replace('/admin');
    } catch (error) {
      report(error);
      logout.disabled = false;
    }
  });
  load().catch(report);
}
