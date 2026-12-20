import { appScript, adminScript, stylesheet, verixSdk } from './assets.js';

const art = {
  wheel: { file: 'wheel', alt: 'Глиняные чаши на столе в мастерской' },
  handbuilding: { file: 'handbuilding', alt: 'Кружки и пиалы ручной лепки на льняной ткани' },
  glazing: { file: 'glazing', alt: 'Глазурованные пиалы и кисть для росписи' },
};

const nav = [['/', 'Главная'], ['/workshops', 'Мастер-классы'], ['/studio', 'О студии']];
const escape = value => String(value).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
const wordmark = `<a class="wordmark" href="/" aria-label="Тихая форма — главная"><span class="brand-mark" aria-hidden="true"><i></i></span><span>тихая форма</span></a>`;
const arrow = '<span class="arrow" aria-hidden="true">↗</span>';

function layout(title, path, body, admin = false, includeVerix = false) {
  const script = admin ? adminScript : appScript;
  const logo = admin ? wordmark.replace('href="/"', 'href="/admin"').replace('главная', 'заявки') : wordmark;
  const links = nav.map(([href, label]) => `<a href="${href}"${href === path ? ' aria-current="page"' : ''}>${label}</a>`).join('');
  return `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#f6f2e9"><meta name="description" content="Тихая форма — камерная студия керамики в Минске.">
<title>${title ? `${title} · ` : ''}Тихая форма${title ? '' : ' — студия керамики в Минске'}</title>
<link rel="icon" href="/assets/favicon.png"><link rel="stylesheet" href="${stylesheet.path}" integrity="${stylesheet.integrity}"><script type="module" src="${script.path}" integrity="${script.integrity}"></script>
</head><body><a class="skip" href="#content">К содержанию</a>
<header class="top"><div class="wrap top-inner">${logo}${admin
    ? '<span class="admin-back">Закрытая панель</span>'
    : `<nav aria-label="Основное меню">${links}</nav><a class="button top-cta" href="/booking">Записаться ${arrow}</a>`}</div></header>
<main id="content">${body}</main>
<footer class="footer"><div class="wrap foot-inner">${logo}<p>Студия керамики · Минск</p>${admin ? '' : '<a href="/privacy">Обработка данных</a>'}</div></footer>
${includeVerix ? `<script src="${verixSdk.path}" data-site-id="${verixSdk.siteId}" data-domain="${verixSdk.siteDomain}" data-config-url="${verixSdk.configUrl}" integrity="${verixSdk.integrity}" crossorigin="anonymous" referrerpolicy="no-referrer" defer></script>\n` : ''}</body></html>`;
}

function cards(workshops, headingTag = 'h3') {
  return `<div class="class-grid">${workshops.map(item => {
    const photo = art[item.slug];
    return `<article class="class-card"><a class="card-photo" href="/booking?workshop=${encodeURIComponent(item.slug)}" tabindex="-1" aria-hidden="true"><img src="/assets/${photo.file}.webp" alt="${photo.alt}" width="560" height="430" loading="lazy"></a>
      <div class="card-body"><p class="class-meta">${item.duration} мин <span>·</span> ${item.price} BYN</p>
      <${headingTag} class="card-title">${escape(item.title)}</${headingTag}><p>${escape(item.description)}</p><a class="text-link" href="/booking?workshop=${encodeURIComponent(item.slug)}" aria-label="Записаться на мастер-класс «${escape(item.title)}»">Записаться ${arrow}</a></div></article>`;
  }).join('')}</div>`;
}

function heading(kicker, title, description) {
  return `<header class="page-heading"><p class="eyebrow">${kicker}</p><h1>${title}</h1>${description ? `<p class="intro">${description}</p>` : ''}</header>`;
}

export function home(workshops, includeVerix = false) {
  return layout('', '/', `
    <section class="hero wrap"><div class="hero-copy"><p class="eyebrow"><span class="rule"></span> Студия керамики · Минск</p>
      <h1>Глина любит<br><em>тишину</em><span class="period">.</span></h1>
      <p class="intro">Замедлитесь, почувствуйте глину в руках и сделайте вещь, которой захочется пользоваться каждый день.</p>
      <div class="hero-actions"><a class="button" href="/workshops">Выбрать мастер-класс ${arrow}</a><a class="text-link" href="/studio">О студии <span aria-hidden="true">→</span></a></div></div>
      <figure class="hero-figure"><img src="/assets/hero.webp" width="1200" height="940" fetchpriority="high" alt="Руки мастера формуют глиняную чашу на гончарном круге"><figcaption><span class="fig-dot"></span> За гончарным кругом</figcaption></figure>
    </section>
    <section class="offer"><div class="wrap"><div class="section-heading"><div><p class="eyebrow"><span class="rule"></span> Для начинающих</p><h2>Мастер-классы</h2></div><a class="text-link" href="/workshops">Все занятия <span aria-hidden="true">→</span></a></div>${cards(workshops)}</div></section>
    <section class="wrap home-note"><h2>От занятия до обжига</h2><p>В студии есть всё необходимое для занятия. Мастер покажет основные приёмы, поможет с формой и подготовит вашу работу к обжигу.</p></section>`, false, includeVerix);
}

export function catalog(workshops) {
  return layout('Мастер-классы', '/workshops', `<section class="wrap page">
    ${heading('Занятия в студии', 'Мастер-классы', 'Попробуйте гончарный круг, лепку или роспись. Все занятия подходят для первого знакомства с керамикой.')}
    ${cards(workshops, 'h2')}<div class="info-strip"><strong>В стоимость входят</strong><p>Материалы, инструменты, помощь мастера и обжиг готовой работы.</p></div></section>`);
}

export function studio() {
  return layout('О студии', '/studio', `<section class="wrap page">
    ${heading('Минск', 'Тихая форма', 'Камерная студия для тех, кому хочется ненадолго отложить телефон и поработать руками.')}
    <div class="story"><img src="/assets/hero.webp" alt="Мастер за гончарным кругом" width="1200" height="940"><div><h2>Как проходит занятие</h2><p>Мы знакомимся с глиной, выбираем форму и пробуем несколько движений вместе с мастером. Дальше у каждого свой темп.</p><p>После занятия изделие высыхает и отправляется в печь. Когда его можно забрать, мы сообщаем об этом по почте.</p><a class="button" href="/workshops">Посмотреть занятия ${arrow}</a></div></div></section>`);
}

export function booking(workshops, selected, csrf) {
  return layout('Записаться', '/booking', `<section class="wrap page form-page">
    ${heading('Запись', 'Время для глины', 'Это учебная форма. Используйте вымышленные имя и адрес почты. Заявка не бронирует реальное занятие.')}
    <div class="form-layout"><form id="booking-form" class="form-panel" action="/api/bookings" method="post">
      <input type="hidden" name="csrf_token" value="${escape(csrf)}">
      <div class="booking-trap" aria-hidden="true"><label>Оставьте поле пустым<input name="website" tabindex="-1" autocomplete="off"></label></div>
      <label>Мастер-класс<select name="workshop" required><option value="">Выберите занятие</option>${workshops.map(item => `<option value="${escape(item.slug)}"${selected === item.slug ? ' selected' : ''}>${escape(item.title)}</option>`).join('')}</select></label>
      <div class="form-row"><label>Ваше имя<input name="name" autocomplete="name" minlength="2" maxlength="80" required></label><label>Электронная почта<input type="email" name="email" autocomplete="email" maxlength="254" required></label></div>
      <label>Количество участников<select name="guests" required><option>1</option><option>2</option><option>3</option><option>4</option></select></label>
      <label>Пожелания <span class="muted">(необязательно)</span><textarea name="comment" rows="3" maxlength="500" placeholder="Например, удобно прийти в субботу"></textarea></label>
      <label class="checkbox"><input name="consent" type="checkbox" required><span>Я согласен на <a href="/privacy">обработку данных</a> для записи.</span></label>
      <button class="button" type="submit" disabled>Отправить заявку ${arrow}</button><p class="feedback" id="booking-feedback" role="status" tabindex="-1" hidden></p>
      <noscript><p>Для отправки заявки включите JavaScript.</p></noscript>
    </form><aside class="booking-aside"><h2>Как это работает</h2><ol><li>Вы выбираете занятие и заполняете форму тестовыми данными.</li><li>После отправки на странице появится номер заявки.</li><li>Администратор сможет подтвердить или отклонить заявку.</li></ol></aside></div></section>`);
}

export function privacy(includeVerix = false) {
  return layout('Обработка данных', '/privacy', `<section class="wrap page prose">${heading('Информация для посетителей', 'Обработка данных', '')}
    <p>Форма записи сохраняет имя, адрес электронной почты, выбранное занятие, число участников и пожелания, если вы их указали. Эти сведения используются для демонстрации обработки заявок.</p>
    <p>Данные заявки доступны администратору студии после входа. На сайте они публично не отображаются. Для защиты форм используются временные файлы cookie. Для административного входа используется сеансовый файл cookie.</p>
    <p>Ежедневная очистка удаляет из рабочей базы заявки старше 90 дней вместе с историей статусов. Автоматическое резервное копирование в приложении отключено.</p>
    ${includeVerix ? '<p>На главной странице подключён знак КиберПаспорта. Для загрузки знака браузер обращается к сервису VERIX, которому виден его сетевой адрес. Форма записи, её содержимое и cookie не передаются этому сервису.</p>' : ''}
    <p>«Тихая форма» — учебный проект. Для демонстрации используйте вымышленные контакты.</p></section>`);
}

export function admin(session, csrf) {
  if (!session) return layout('Вход администратора', '/admin', `<section class="wrap page login-page">
    ${heading('Администрирование', 'Вход', 'Для входа подойдёт код из приложения или код восстановления. Для получения контактов и смены статуса нужен новый код из приложения.')}
    <form id="login-form" class="form-panel" action="/api/admin/login" method="post"><input type="hidden" name="csrf_token" value="${escape(csrf)}"><label>Логин<input name="username" autocomplete="username" autocapitalize="none" minlength="3" maxlength="32" required></label>
    <label>Пароль<input name="password" type="password" autocomplete="current-password" maxlength="128" required></label>
    <label>Код из приложения или код восстановления<input name="code" autocapitalize="none" autocomplete="one-time-code" pattern="(?:[0-9]{6}|(?:[A-Za-z0-9_]|-){27})" maxlength="27" required></label>
    <button class="button" type="submit" disabled>Войти ${arrow}</button><p class="feedback" id="login-feedback" role="status" hidden></p><noscript><p>Для входа включите JavaScript.</p></noscript></form></section>`, true);
  return layout('Заявки', '/admin', `<section id="dashboard" class="wrap page dashboard" data-csrf="${escape(session.csrf)}">
    <dialog id="action-dialog" aria-labelledby="action-title" aria-describedby="action-description">
      <form class="form-panel" method="dialog" autocomplete="off">
        <h2 id="action-title">Подтвердите действие</h2>
        <p id="action-description"></p>
        <label>Новый код из приложения<input name="confirmation" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" autofocus required></label>
        <p>Если вы уже использовали текущий код, дождитесь следующего. Резервный код подходит только для входа.</p>
        <div><button class="button" type="submit" value="approve">Подтвердить</button>
        <button class="button secondary" type="submit" value="cancel" formnovalidate>Отмена</button></div>
      </form>
    </dialog>
    <div class="dashboard-heading">${heading('Администрирование', 'Заявки', 'Просматривайте записи на мастер-классы и обновляйте их статус.')}<button id="logout" class="button secondary" type="button">Выйти</button></div>
    <dl id="counts" class="counts"><div><dt>Новые</dt><dd id="count-new">—</dd></div><div><dt>Подтверждённые</dt><dd id="count-confirmed">—</dd></div><div><dt>Отклонённые</dt><dd id="count-declined">—</dd></div></dl>
    <div class="admin-controls"><label>Статус заявки<select id="status-filter"><option value="">Все статусы</option><option value="new">Новые</option><option value="confirmed">Подтверждённые</option><option value="declined">Отклонённые</option></select></label></div>
    <p class="feedback" id="admin-feedback" role="status" hidden></p><div id="bookings-list"></div>
    <details class="form-panel account-settings"><summary>Безопасность аккаунта</summary>
      <p id="session-info"></p>
      <form id="password-form" action="/api/admin/password" method="post">
        <label>Текущий пароль<input name="password" type="password" autocomplete="current-password" maxlength="128" required></label>
        <label>Новый пароль<input name="newPassword" type="password" autocomplete="new-password" minlength="16" maxlength="128" required></label>
        <label>Новый код из приложения<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
        <p>Используйте 16–128 символов. Не включайте в пароль логин, название студии или домен проекта.</p>
        <button type="submit" class="button secondary" disabled>Сменить пароль и выйти</button>
      </form>
      <button id="revoke-sessions" type="button" class="button secondary">Завершить все сеансы</button>
      <p class="feedback" id="password-feedback" role="status" hidden></p>
    </details>
    <div class="pagination" id="pagination" hidden><button type="button" class="button secondary" id="previous">← Назад</button><span id="page-number"></span><button type="button" class="button secondary" id="next">Далее →</button></div>
    <noscript><p>Для просмотра заявок включите JavaScript.</p></noscript></section>`, true);
}

export function notFound() {
  return layout('Страница не найдена', '', `<section class="wrap page prose">${heading('404', 'Страница не найдена', '')}<a class="button" href="/">На главную ${arrow}</a></section>`);
}
