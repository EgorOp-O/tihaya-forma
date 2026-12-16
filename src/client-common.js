function browserReady(admin = false) {
  return window.isSecureContext && typeof fetch === 'function' && typeof FormData === 'function'
    && typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
    && typeof Object.fromEntries === 'function'
    && (!admin || (typeof HTMLDialogElement !== 'undefined' && typeof HTMLDialogElement.prototype.showModal === 'function'));
}

async function request(path, { method = 'GET', body, csrf } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrf) headers['X-CSRF-Token'] = csrf;
  let response;
  try {
    // Firefox sends Origin: null on same-origin POST under document-wide no-referrer.
    // Send only the origin for this fetch. Cross-origin requests and redirects remain forbidden.
    response = await fetch(path, { method, headers, body: JSON.stringify(body), cache: 'no-store',
      credentials: 'same-origin', mode: 'same-origin', referrerPolicy: 'strict-origin',
      redirect: 'error', signal: AbortSignal.timeout(15000) });
  } catch {
    throw new Error('Не удалось связаться с сервером. Попробуйте ещё раз.');
  }
  if (response.status === 204) return;
  if (response.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') {
    throw new Error('Сервис временно недоступен. Повторите попытку позже.');
  }
  const data = await response.json();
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
  if (!browserReady(id !== 'booking-form')) {
    show(feedback, 'Откройте страницу в современном браузере через защищённое соединение.', true);
    return;
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    feedback.hidden = true;
    try {
      await submit(form, Object.fromEntries(new FormData(form)), feedback);
    } catch (error) {
      show(feedback, error.message, true);
      for (const field of form.querySelectorAll('input[type="password"],input[name="code"]')) field.value = '';
    } finally {
      button.disabled = false;
    }
  });
  button.disabled = false;
}
