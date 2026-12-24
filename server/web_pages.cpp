#include "web_pages.h"

#include <QDateTime>
#include <QJsonObject>
#include <QLocale>

QString page(const QString &body, const QString &appearance, bool refresh)
{
    const auto fields = appearance.split('.');
    const QString theme = fields.value(0, "system");
    const QString accent = fields.value(1, "blue");
    const QString size = fields.value(2, "normal");
    return QStringLiteral("<!doctype html><html lang='ru' data-theme='%1' data-accent='%2' data-text-size='%3'>"
        "<head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1, viewport-fit=cover'>%4"
        "<title>Переклик · Мессенджер</title><link rel='stylesheet' href='/style.css'></head><body%5>%6</body></html>")
        .arg(theme, accent, size, refresh ? "<meta http-equiv='refresh' content='3'>" : "",
             body.startsWith("<main class='timeline'") ? " class='thread-page'" : "", body);
}

QString authPage(bool registration, const QString &error)
{
    return QStringLiteral("<main class='login-card'><strong class='mark' aria-hidden='true'>П</strong><h1>Переклик</h1>"
        "<nav class='auth-switch'><a href='/'%1>Вход</a><a href='/?register=1'%2>Регистрация</a></nav>"
        "<form id='login-form' method='post' action='/%3'><label>Имя<input name='name' autocomplete='username' required maxlength='24'></label>"
        "<label>Пароль<input name='password' type='password' autocomplete='%4' required maxlength='256'%5></label>"
        "%6<label id='auth-password-toggle' hidden><input id='show-auth-password' type='checkbox'>Показать пароль</label>"
        "<button class='primary'>%7</button><p id='login-error' role='status'>%8</p></form>"
        "<script src='/auth.js' defer></script></main>")
        .arg(registration ? "" : " aria-current='page'", registration ? " aria-current='page'" : "",
             registration ? "register" : "login", registration ? "new-password" : "current-password",
             registration ? " minlength='12'" : "",
             registration ? "<p class='auth-hint'>Имя из 3–24 букв, цифр или знаков подчёркивания. Пароль от 12 символов.</p>"
                            "<label>Повтори пароль<input name='confirmation' type='password' autocomplete='new-password' required></label>" : "",
             registration ? "Создать аккаунт" : "Войти", error.toHtmlEscaped());
}

QByteArray chatUrl(qint64 peer) { return peer ? "/?peer=" + QByteArray::number(peer) : "/"; }
QString style(const QByteArray &value)
{
    const auto fields = QString::fromLatin1(value).split('.');
    const QString theme = fields.value(0);
    const QString accent = fields.value(1);
    const QString size = fields.value(2);
    return (theme == "dark" || theme == "light" ? theme : QString("system")) + '.'
        + (accent == "teal" || accent == "violet" ? accent : QString(theme == "teal" ? "teal" : "blue")) + '.'
        + (size == "large" || size == "extra" ? size : QString(theme == "large" ? "large" : "normal"));
}

QString timeline(const QJsonArray &rows, qint64 self, qint64 peer, qint64 before)
{
    QString result = "<main class='timeline' aria-label='Сообщения'>";
    if (before) result += QString("<a class='timeline-link' href='/thread?peer=%1#latest'>К последним сообщениям</a>").arg(peer);
    if (rows.isEmpty()) result += "<p class='empty'>В диалоге пока нет сообщений.</p>";
    if (rows.size() == 200) result += QString("<a class='timeline-link' href='/thread?peer=%1&amp;before=%2'>Более ранние сообщения</a>")
        .arg(peer).arg(rows.first().toObject().value("id").toInteger());
    QDate previous;
    const QLocale russian(QLocale::Russian);
    for (const auto &item : rows) {
        const auto row = item.toObject();
        const bool own = row["sender"].toInteger() == self;
        const auto created = QDateTime::fromSecsSinceEpoch(row["created"].toInteger());
        if (created.date() != previous) {
            if (previous.isValid()) result += "</section>";
            previous = created.date();
            result += "<section class='message-day'><h3 class='day-label'>"
                + russian.toString(previous, "d MMMM yyyy").toHtmlEscaped() + "</h3>";
        }
        result += QString("<article class='bubble%1'><p>%2</p><div class='message-meta'><time>%3</time>")
            .arg(own ? " mine" : "", (row["encrypted"].toBool() ? QString("Зашифрованное сообщение. Открой приложение «Переклик».")
                                          : row["body"].toString()).toHtmlEscaped(), created.toString("HH:mm"));
        if (own)
            result += QString("<a class='message-action' title='Удалить сообщение' aria-label='Удалить сообщение' "
                "href='/confirm-delete?id=%1&amp;peer=%2'>···</a>").arg(row["id"].toInteger()).arg(peer);
        result += "</div></article>";
    }
    if (previous.isValid()) result += "</section>";
    return result + "<span id='latest'></span></main>";
}

QString select(const QString &key, const QString &selected,
                      const QList<QPair<QString, QString>> &items)
{
    QString result = "<select name='" + key + "'>";
    for (const auto &[value, title] : items)
        result += QString("<option value='%1'%2>%3</option>").arg(value, value == selected ? " selected" : "", title);
    return result + "</select>";
}

static QString icon(const char *name)
{
    return QString("<svg class='icon' aria-hidden='true'><use href='#icon-%1'/></svg>").arg(QString::fromLatin1(name));
}

QString workspace(qint64 self, const QString &name, qint64 peer, const QString &peerName,
              const QJsonArray &contacts, const QString &panel, const QString &filter,
              const QString &appearance)
{
    const auto current = QString::fromLatin1(chatUrl(peer));
    const auto panelUrl = current + (peer ? "&amp;panel=" : "?panel=");
    const QString artwork = "<svg class='icon-library' aria-hidden='true' xmlns='http://www.w3.org/2000/svg'>"
        "<symbol id='icon-menu' viewBox='0 0 24 24'><path d='M4 6h16M4 12h16M4 18h16'/></symbol>"
        "<symbol id='icon-search' viewBox='0 0 24 24'><circle cx='10.8' cy='10.8' r='6.3'/><path d='m16 16 4 4'/></symbol>"
        "<symbol id='icon-compose' viewBox='0 0 24 24'><path d='M12 5H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-6m-9 2 1-4 7-7 3 3-7 7z'/></symbol>"
        "<symbol id='icon-more' viewBox='0 0 24 24'><circle cx='5' cy='12' r='1'/><circle cx='12' cy='12' r='1'/><circle cx='19' cy='12' r='1'/></symbol>"
        "<symbol id='icon-back' viewBox='0 0 24 24'><path d='m12 5-7 7 7 7M5 12h14'/></symbol>"
        "<symbol id='icon-call' viewBox='0 0 24 24'><path d='M8 3H5a2 2 0 0 0-2 2c0 8.8 7.2 16 16 16a2 2 0 0 0 2-2v-3l-5-2-2 2a12 12 0 0 1-6-6l2-2z'/></symbol>"
        "<symbol id='icon-smile' viewBox='0 0 24 24'><circle cx='12' cy='12' r='9'/><path d='M8 14a4.5 4.5 0 0 0 8 0M9 9.5h.01m6 0h.01'/></symbol>"
        "<symbol id='icon-clip' viewBox='0 0 24 24'><path d='m9 15 7-7a2 2 0 0 1 3 3l-8 8a4.2 4.2 0 0 1-6-6l8-8'/></symbol>"
        "<symbol id='icon-send' viewBox='0 0 24 24'><path d='m3 11 18-8-7 18-3-8-8-2zm8 2L21 3'/></symbol>"
        "<symbol id='icon-mic' viewBox='0 0 24 24'><rect x='9' y='3' width='6' height='12' rx='3'/><path d='M5 11a7 7 0 0 0 14 0m-7 7v3m-3 0h6'/></symbol>"
        "<symbol id='icon-pin' viewBox='0 0 24 24'><path d='m14 3 7 7-4 1-3 3v3l-7-7h3l3-3zm-4 11-7 7'/></symbol>"
        "<symbol id='icon-check' viewBox='0 0 24 24'><path d='m5 12 4 4 10-10'/></symbol>"
        "<symbol id='icon-read' viewBox='0 0 24 24'><path d='m2 12 4 4L16 6m-6 10 2 2 10-10'/></symbol>"
        "<symbol id='icon-reply' viewBox='0 0 24 24'><path d='m9 5-6 6 6 6v-4h5a6 6 0 0 1 6 6v-4a6 6 0 0 0-6-6H9z'/></symbol>"
        "<symbol id='icon-copy' viewBox='0 0 24 24'><rect x='8' y='8' width='12' height='12' rx='2'/><path d='M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2'/></symbol>"
        "<symbol id='icon-trash' viewBox='0 0 24 24'><path d='M4 7h16M6 7l1 14h10l1-14M9 7V4h6v3m-5 3v7m4-7v7'/></symbol>"
        "<symbol id='icon-chat' viewBox='0 0 24 24'><path d='M4 5h16v12h-9l-5 4v-4H4zM8 10h8m-8 3h5'/></symbol></svg>";
    QString sidebar = "<aside class='sidebar'><header class='sidebar-brand'>"
        "<a class='mark' href='/' aria-label='Переклик'>П</a><div class='brand-text'><strong>Переклик</strong>"
        "<span class='profile-name'>@" + name.toHtmlEscaped() + "</span></div>"
        "<a class='icon-button new-chat' href='" + panelUrl + "find' aria-label='Новый чат' title='Новый чат'>"
        + icon("compose") + "</a></header><div class='sidebar-tools'>"
        "<details class='sidebar-menu'><summary class='icon-button' aria-label='Меню' title='Меню'>"
        + icon("menu") + "</summary><div class='sidebar-popover'><a href='" + panelUrl + "settings'>Настройки</a>"
        "<button type='button' id='queued-chats' data-section='queue' aria-pressed='false'>В очереди</button></div></details>"
        "<form class='filter-form' id='dialog-filter' method='get' action='/'><input type='search' id='dialog-search' "
        "name='q' placeholder='Поиск по диалогам' aria-label='Поиск по диалогам' value=\"" + filter.toHtmlEscaped() + "\">"
        + icon("search") + "</form></div>"
        "<nav class='chat-folders' aria-label='Папки чатов'>"
        "<button type='button' id='all-chats' data-section='chats' aria-pressed='true'>Все</button>"
        "<button type='button' id='unread-chats' data-section='unread' aria-pressed='false'>Новые"
        "<span id='unread-total' class='unread-count' hidden></span></button>"
        "<button type='button' data-section='contacts' aria-pressed='false'>Контакты</button>"
        "<button type='button' data-section='archive' aria-pressed='false'>Архив</button></nav>"
        "<h2 id='section-title' class='visually-hidden'>Чаты</h2>"
        "<nav id='contacts' aria-label='Диалоги'>";
    QString term = filter.trimmed();
    if (term.startsWith('@')) term.remove(0, 1);
    bool found = false;
    for (const auto &item : contacts) {
        const auto row = item.toObject();
        const auto who = row["name"].toString();
        if (row["archived"].toBool() || !row["created"].toInteger() || !who.contains(term, Qt::CaseInsensitive))
            continue;
        found = true;
        const auto preview = (row["sender"].toInteger() == self ? QString("Ты: ") : QString())
            + (row["queued"].toBool() ? QString("Ожидает отправки") :
               row["encrypted"].toBool() ? QString("Зашифрованное сообщение") : row["body"].toString().simplified().left(90));
        sidebar += QString("<a class='contact' href='%1' aria-current='%2'><span class='avatar' aria-hidden='true'>%3</span>"
            "<span class='contact-summary'><strong>%4</strong><small>%5</small></span><time>%6</time></a>")
            .arg(QString::fromLatin1(chatUrl(row["id"].toInteger())),
                 row["id"].toInteger() == peer ? "true" : "false", who.left(1).toUpper().toHtmlEscaped(),
                 who.toHtmlEscaped(), preview.toHtmlEscaped(),
                 QDateTime::fromSecsSinceEpoch(row["created"].toInteger()).toString("HH:mm"));
    }
    if (!found) sidebar += term.isEmpty() ? "<p class='empty'>Переписок пока нет.</p>" : "<p class='empty'>Диалоги не найдены.</p>";
    sidebar += "</nav></aside>";
    const bool opened = !peerName.isEmpty();
    QString content = "<section class='conversation empty-conversation'><div class='messages'>"
        "<div class='empty welcome-card'><span class='welcome-icon'>" + icon("chat")
        + "</span><h2>Открой диалог</h2><p>Выбери чат слева или найди собеседника по имени.</p>"
        "<a class='primary' href='" + panelUrl + "find'>Новый чат</a></div>"
        "<p id='web-status' role='status' hidden></p></div></section>";
    if (opened) {
        const auto &who = peerName;
        content = QString("<section class='conversation' aria-label='Переписка'><header class='chat-header'>"
            "<a id='back' class='icon-button' href='/' aria-label='К списку чатов'>%4</a><span class='avatar' aria-hidden='true'>%1</span>"
            "<div class='chat-identity'><h2>@%2</h2><span id='connection'>Личный чат</span></div>"
            "<button type='button' class='icon-button' id='search-chat' aria-label='Поиск по чату' title='Поиск по чату' "
            "aria-controls='chat-search' aria-expanded='false'>%5</button>"
            "<button type='button' class='icon-button' disabled aria-label='Звонки пока недоступны' title='Звонки пока недоступны'>%6</button>"
            "<button type='button' class='icon-button' id='dialog-actions' aria-label='Действия с диалогом' title='Действия с диалогом'>%7</button></header>"
            "<dialog id='dialog-menu'><header class='dialog-header'><h2>Действия с диалогом</h2>"
            "<form method='dialog'><button class='quiet'>Закрыть</button></form></header>"
            "<div class='dialog-form'><button type='button' class='quiet' data-dialog-action='contact'>Добавить в контакты</button>"
            "<button type='button' class='quiet' data-dialog-action='pin'>Закрепить чат</button>"
            "<button type='button' class='quiet' data-dialog-action='archive'>В архив</button></div></dialog>"
            "<input type='search' id='chat-search' aria-label='Поиск по переписке' "
            "placeholder='Поиск по переписке' hidden>"
            "<p id='search-status' class='search-empty' role='status' hidden></p>"
            "<div class='message-bar' id='pin-bar' hidden><span id='pin-text'></span>"
            "<button type='button' class='quiet' id='unpin-message'>Открепить</button></div>"
            "<div class='messages' id='web-messages' role='log' data-peer='%3' data-name='%2'></div>"
            "<details class='web-key-settings'><summary>Настройки шифрования</summary>"
            "<div class='web-key-actions'><button class='quiet' id='import-key'>Импорт ключа</button>"
            "<button class='quiet' id='export-key' disabled>Копия ключа</button>"
            "<button class='quiet' id='verify-key' disabled>Сверить отпечаток</button></div></details>"
            "<p id='web-status' role='status'>Подготовка сквозного шифрования…</p>"
            "<div class='message-bar' id='selection-bar' hidden><button type='button' class='quiet' id='copy-selection'>"
            "Копировать выбранное</button><button type='button' class='quiet' id='finish-selection'>Готово</button></div>"
            "<div class='message-bar' id='reply-bar' hidden><div class='reply-draft'>"
            "<strong id='reply-author'></strong><span id='reply-text'></span></div>"
            "<button type='button' class='quiet' id='cancel-reply'>Отмена</button></div>"
            "<form id='composer'><div class='composer-field'><button type='button' class='icon-button' id='open-emoji' aria-label='Эмодзи' title='Эмодзи'>%8</button>"
            "<textarea id='draft' required rows='1' maxlength='4096' enterkeyhint='send' aria-label='Сообщение' "
            "placeholder='Сообщение'></textarea><button type='button' class='icon-button' disabled "
            "aria-label='Вложения пока недоступны' title='Вложения пока недоступны'>%9</button></div>"
            "<button class='primary' id='web-send' disabled aria-label='Отправить' title='Отправить'>"
            "<span class='send-icon'>%10</span><span class='mic-icon' hidden>%11</span></button></form>"
            "<dialog id='emoji-dialog'><header class='dialog-header'><h2>Эмодзи</h2>"
            "<form method='dialog'><button class='quiet'>Закрыть</button></form></header><div id='emoji-list'></div></dialog>"
            "<dialog id='message-menu' aria-label='Действия с сообщением'>"
            "<div class='message-menu-actions'>"
            "<button type='button' class='quiet' id='reply-message'>%12 Ответить</button>"
            "<button type='button' class='quiet' id='copy-message'>%13 <span>Копировать</span></button>"
            "<button type='button' class='quiet' id='pin-message'>%14 <span>Закрепить</span></button>"
            "<button type='button' class='quiet' id='quote-message' hidden>Цитировать выделенное</button>"
            "<button type='button' class='quiet' id='translate-message'>Перевести…</button>"
            "<button type='button' class='quiet' id='edit-message'>Изменить…</button>"
            "<button type='button' class='quiet' id='forward-message'>Переслать…</button>"
            "<button type='button' class='quiet' id='select-message'>Выбрать</button>"
            "<button type='button' class='danger' id='remove-message'>%15 <span>Удалить</span></button>"
            "<small id='edit-date' hidden></small></div></dialog>"
            "<dialog id='message-task'><header class='dialog-header'><h2 id='message-task-title'></h2></header>"
            "<form class='dialog-form' id='message-task-form'>"
            "<label id='message-task-text-label'>Текст<textarea id='message-task-text' rows='4' maxlength='4096'></textarea></label>"
            "<label id='message-task-peer-label'>Собеседник<input type='text' id='message-task-peer' list='message-recipients' "
            "placeholder='@имя' autocapitalize='none' maxlength='25'><datalist id='message-recipients'></datalist></label>"
            "<p id='message-task-error' role='status' hidden></p>"
            "<div class='dialog-footer'><button type='submit' class='primary' id='message-task-submit'>Сохранить</button>"
            "<button type='button' class='quiet' id='cancel-message-task'>Отмена</button></div></form></dialog>"
            "<dialog id='key-dialog'><form method='dialog' id='key-form' class='dialog-form'><h2 id='key-title'>Ключ</h2>"
            "<p id='key-explanation'></p><input id='key-file' type='file' aria-label='Файл ключа' accept='.key' hidden>"
            "<label id='key-field-label'>Локальная фраза<input type='password' id='key-input' autocomplete='off' required></label>"
            "<div class='dialog-footer'><button class='primary' value='ok'>Продолжить</button>"
            "<button class='quiet' type='button' id='cancel-key'>Отмена</button></div></form></dialog>"
            "</section>")
            .arg(who.left(1).toUpper().toHtmlEscaped(), who.toHtmlEscaped(), QString::number(peer),
                 icon("back"), icon("search"), icon("call"), icon("more"), icon("smile"), icon("clip"),
                 icon("send"), icon("mic"), icon("reply"), icon("copy"), icon("pin"), icon("trash"));
    }
    QString overlay;
    if (panel == "find" || panel == "settings") {
        const auto title = panel == "find" ? QString("Новый чат") : QString("Настройки");
        overlay = "<a class='panel-backdrop' href='" + current + "' tabindex='-1' aria-hidden='true'></a>"
            "<dialog open aria-labelledby='panel-title'><header class='dialog-header'><h2 id='panel-title'>" + title
            + "</h2><a href='" + current + "' class='quiet'>Закрыть</a></header>";
        if (panel == "find")
            overlay += "<form class='dialog-form' method='post' action='/find'><label>Точное имя собеседника"
                "<input name='name' placeholder='@имя' required maxlength='25' autocapitalize='none' autofocus></label>"
                "<button class='primary'>Найти</button></form>";
        else {
            const auto fields = appearance.split('.');
            overlay += QString("<form class='dialog-form' method='post' action='/appearance'>"
                "<input type='hidden' name='peer' value='%1'><label>Тема%2</label><label>Акцент%3</label>"
                "<label>Размер сообщений%4</label><button class='primary'>Применить</button>"
                "<button class='quiet' name='reset' value='1'>Сбросить оформление</button></form>")
                .arg(QString::number(peer), select("theme", fields.value(0), {{"system","Как на устройстве"},{"light","Светлая"},{"dark","Тёмная"}}),
                     select("accent", fields.value(1), {{"violet","Сиреневый"},{"teal","Бирюзовый"},{"blue","Синий"}}),
                     select("size", fields.value(2), {{"normal","Обычный"},{"large","Крупный"},{"extra","Очень крупный"}}));
            overlay += "<form class='settings-logout' method='post' action='/logout'><button class='quiet'>Выйти</button></form>";
        }
        overlay += "</dialog>";
    }
    return "<main class='workspace" + QString(opened ? " chat-open" : "") + "'>" + artwork + sidebar + content
        + "</main>" + overlay + "<script type='module' src='/web-e2ee.mjs'></script>";
}
