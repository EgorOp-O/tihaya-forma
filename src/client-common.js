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
      if (form.elements.code) form.elements.code.value = '';
    } finally {
      button.disabled = false;
    }
  });
}
