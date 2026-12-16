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
