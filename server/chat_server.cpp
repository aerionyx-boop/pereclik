#include "chat_server.h"
#include "web_pages.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QHttpHeaders>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPasswordDigestor>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QUrlQuery>
#include <QUuid>
#include <stdexcept>

namespace {
using Response = QHttpServerResponse;
using Status = Response::StatusCode;
constexpr int SessionSeconds = 7 * 86400;
constexpr auto SessionCookieName = "__Host-linea_session";

qint64 now() { return QDateTime::currentSecsSinceEpoch(); }

QByteArray randomBytes(int count)
{
    QByteArray bytes;
    while (bytes.size() < count) {
        const auto value = QRandomGenerator::system()->generate();
        bytes.append(reinterpret_cast<const char *>(&value), sizeof(value));
    }
    return bytes.left(count);
}

QByteArray sessionDigest(const QByteArray &token)
{
    // В базе лежит хэш с префиксом, который отделяет токены сессий от других данных.
    return QCryptographicHash::hash("linea/https/session/v1:" + token, QCryptographicHash::Sha256);
}

QByteArray passwordHash(const QString &password, const QByteArray &salt)
{
    // PBKDF2 замедляет перебор, а индивидуальная соль разделяет хэши аккаунтов.
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha256,
        password.toUtf8(), salt, 600000, 32);
}

bool equalHash(const QByteArray &left, const QByteArray &right)
{
    if (left.size() != right.size())
        return false;
    // Проверяем все байты хэшей одинаковой длины, даже если различие уже найдено.
    unsigned char difference = 0;
    for (qsizetype i = 0; i < left.size(); ++i)
        difference |= static_cast<unsigned char>(left[i] ^ right[i]);
    return difference == 0;
}

qint64 number(const QString &value)
{
    bool ok = false;
    const auto id = value.toLongLong(&ok);
    return ok && id > 0 ? id : 0;
}

QByteArray base64Url(const QString &value)
{
    const auto encoded = value.toLatin1();
    const auto decoded = QByteArray::fromBase64(encoded,
        QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    return decoded.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == encoded
        ? decoded : QByteArray();
}

QString username(const QString &value)
{
    return value.trimmed().toLower().normalized(QString::NormalizationForm_C);
}

bool validName(const QString &name)
{
    static const QRegularExpression letters(QStringLiteral("^[\\p{L}\\p{N}_]{3,24}$"));
    return letters.match(name).hasMatch();
}

QByteArray cookie(const QHttpServerRequest &request, const QByteArray &name)
{
    for (const auto &entry : request.value("Cookie").split(';')) {
        const auto part = entry.trimmed();
        if (part.startsWith(name + '='))
            return part.mid(name.size() + 1).left(100);
    }
    return {};
}

Response reply(const QByteArray &mime, const QByteArray &body, int code = 200,
               const QByteArray &setCookie = {}, const QByteArray &location = {})
{
    Response response(mime, body, static_cast<Status>(code));
    auto headers = response.headers();
    headers.append("server", "LocalChat");
    headers.append("cache-control", "no-store");
    headers.append("x-content-type-options", "nosniff");
    headers.append("referrer-policy", "same-origin");
    // Веб-клиент загружает свои скрипты с этого сервера. Встроенный JS политика запрещает.
    headers.append("content-security-policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'");
    if (!setCookie.isEmpty()) headers.append("set-cookie", setCookie);
    if (!location.isEmpty()) headers.append("location", location);
    response.setHeaders(std::move(headers));
    return response;
}

Response json(const QJsonValue &value, int code = 200, const QByteArray &setCookie = {})
{
    const auto document = value.isArray() ? QJsonDocument(value.toArray()) : QJsonDocument(value.toObject());
    return reply("application/json; charset=utf-8", document.toJson(QJsonDocument::Compact), code, setCookie);
}

Response html(const QString &body, const QString &appearance, bool refresh = false, int code = 200)
{
    return reply("text/html; charset=utf-8", page(body, appearance, refresh).toUtf8(), code);
}

Response redirect(const QByteArray &location, const QByteArray &setCookie = {})
{
    return reply("text/plain; charset=utf-8", {}, 303, setCookie, location);
}

Response successful(bool api, const QByteArray &location, const QByteArray &setCookie = {})
{
    return api ? json(QJsonObject{}, 200, setCookie) : redirect(location, setCookie);
}

QByteArray sessionCookie(const QByteArray &token, int maxAge)
{
    return QByteArray(SessionCookieName) + '=' + token + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="
        + QByteArray::number(maxAge);
}

Fields readInput(const QHttpServerRequest &request, bool api)
{
    const QByteArray body = request.body();
    if (body.size() > ChatServer::MaxRequestBytes)
        throw RequestError{413, "Запрос слишком большой."};
    const QByteArray origin = request.value("Origin");
    const QByteArray expected = "https://" + request.value("Host");
    const QByteArray mime = request.value("Content-Type").split(';').first();
    // Форма требует свой Origin, а настольный клиент может не присылать его.
    if (origin != expected && (!api || !origin.isEmpty()))
        throw RequestError{403, "Запрос отклонён."};
    Fields result;
    if (api) {
        // Помечаем JSON-запрос отдельным заголовком: обычная HTML-форма не может его выставить.
        if (request.value("X-Local-Chat") != "1" || mime != "application/json")
            throw RequestError{403, "Запрос отклонён."};
        const QJsonDocument document = QJsonDocument::fromJson(body);
        if (!document.isObject())
            throw RequestError{400, "Некорректный запрос."};
        const QJsonObject object = document.object();
        for (auto it = object.begin(); it != object.end(); ++it) {
            const QJsonValue value = it.value();
            if (value.isString())
                result.insert(it.key(), value.toString());
            else if (value.isDouble())
                result.insert(it.key(), QString::number(value.toInteger()));
        }
        return result;
    }
    if (mime != "application/x-www-form-urlencoded")
        throw RequestError{403, "Запрос отклонён."};
    for (const QByteArray &field : body.split('&')) {
        const qsizetype equals = field.indexOf('=');
        if (equals < 0)
            continue;
        const QByteArray key = field.left(equals).replace('+', ' ');
        const QByteArray value = field.mid(equals + 1).replace('+', ' ');
        result.insert(QUrl::fromPercentEncoding(key), QUrl::fromPercentEncoding(value));
    }
    return result;
}

PendingMessage messageFromRequest(qint64 self, qint64 peer, const Fields &input)
{
    const auto body = input.value("body");
    const auto clientId = input.value("client_id");
    const auto uuid = QUuid::fromString(clientId);
    if (!peer || peer == self || !body.startsWith("e2e1.") || body.size() > 6000
        || base64Url(body.mid(5)).size() <= 40 || uuid.isNull() || uuid.toString(QUuid::WithoutBraces) != clientId)
        throw RequestError{400, "Сервер принимает только зашифрованные сообщения. Обнови приложение «Переклик»."};
    return {self, peer, body, clientId, now()};
}

}

ChatServer::ChatServer(ChatStore &store) : store(store) {}

Response ChatServer::handle(const QHttpServerRequest &request)
{
    const QString path = request.url().path();
    const bool api = path.startsWith("/api/");
    const bool posting = request.method() == QHttpServerRequest::Method::Post;
    try {
        if (!posting && (path == "/style.css" || path == "/auth.js"
            || path == "/web-e2ee.mjs" || path == "/sodium.mjs")) {
            QFile asset(':' + path);
            if (!asset.open(QIODevice::ReadOnly))
                throw std::runtime_error("Missing web resource");
            return reply(path == "/style.css" ? "text/css; charset=utf-8" : "text/javascript; charset=utf-8",
                         asset.readAll());
        }
        Fields input;
        if (posting) {
            input = readInput(request, api);
        } else {
            for (const auto &field : request.query().queryItems(QUrl::FullyDecoded))
                input.insert(field.first, field.second);
        }
        const QByteArray token = cookie(request, SessionCookieName);
        const QString appearance = style(cookie(request, "appearance"));
        if (posting && (path == "/login" || path == "/register" || path == "/api/login" || path == "/api/register"))
            return authenticate(request, input, token, api, path.endsWith("/register"));

        std::optional<Account> account;
        if (token.size() == 43)
            account = store.findSession(sessionDigest(token), now());
        if (!account) {
            if (api)
                throw RequestError{401, "Войдите в аккаунт."};
            return html(authPage(input.contains("register")), appearance);
        }
        return handleAuthenticated(request, *account, input, token, appearance);
    } catch (const RequestError &failure) {
        if (api) return json(QJsonObject{{"error", failure.text}}, failure.status);
        if (path == "/login" || path == "/register")
            return html(authPage(path == "/register", failure.text), {}, false, failure.status);
        return html("<main class='login-card'><p>" + failure.text.toHtmlEscaped()
                    + "</p><a href='/'>К диалогам</a></main>", {}, false, failure.status);
    } catch (const std::exception &error) {
        qWarning("%s", error.what());
        return api ? json(QJsonObject{{"error", "Хранилище временно недоступно."}}, 503)
                   : html("<main class='login-card'>Хранилище временно недоступно.</main>", {}, false, 503);
    }
}

Response ChatServer::handleAuthenticated(const QHttpServerRequest &request, const Account &account,
                                         const Fields &input, const QByteArray &token, const QString &appearance)
{
    const QString path = request.url().path();
    const bool api = path.startsWith("/api/");
    const bool posting = request.method() == QHttpServerRequest::Method::Post;
    const qint64 self = account.id;
    const QString &name = account.name;
    const qint64 peer = number(input.value("peer"));
    if (!posting && path == "/api/session")
        return json(QJsonObject{{"id", self}, {"name", name}});
    if (!posting && path == "/api/contacts")
        return json(store.contacts(self));
    if (posting && path == "/api/dialogs") {
        bool validValue = false;
        const auto value = input.value("value").toLongLong(&validValue);
        if (!validValue || value < 0)
            throw RequestError{400, "Недопустимое действие с диалогом."};
        store.updateDialog(self, peer, input.value("action"), value);
        return json(QJsonObject{});
    }
    if (posting && (path == "/logout" || path == "/api/logout")) {
        store.endSession(sessionDigest(token));
        return successful(api, "/", sessionCookie("", 0));
    }
    if (posting && (path == "/find" || path == "/api/people/find")) {
        rate(request, "find", 30);
        QString lookup = input.value("name").trimmed();
        if (lookup.startsWith('@')) lookup.remove(0, 1);
        lookup = username(lookup);
        if (!validName(lookup) || lookup == name)
            throw RequestError{400, "Введите точное имя другого аккаунта."};
        const auto user = store.findAccount(lookup);
        if (!user) throw RequestError{404, "Аккаунт не найден."};
        return api ? json(QJsonObject{{"id", user->id}, {"name", lookup}}) : redirect(chatUrl(user->id));
    }
    if (posting && path == "/api/keys") {
        const auto key = input.value("public_key");
        if (key.size() != 43 || base64Url(key).size() != 32)
            throw RequestError{400, "Некорректный публичный ключ."};
        store.publishKey(self, key);
        return json(QJsonObject{});
    }
    if (!posting && path == "/api/keys/self")
        return json(QJsonObject{{"public_key", store.publicKey(self)}});
    if (!posting && path == "/api/keys") {
        const auto user = store.findAccount(peer);
        if (!user || peer == self || user->name != username(input.value("name")))
            throw RequestError{404, "Собеседник не найден."};
        return json(QJsonObject{{"public_key", user->publicKey}});
    }
    if (posting && path == "/api/messages") {
        const auto message = messageFromRequest(self, peer, input);
        const auto id = store.saveMessage(message, input.value("queued") == "1");
        return json(QJsonObject{{"id", id}});
    }
    if (posting && path == "/api/messages/edit") {
        bool validRevision = false;
        const auto revision = input.value("edited").toLongLong(&validRevision);
        const auto id = number(input.value("id"));
        if (!id || !validRevision || revision < 0)
            throw RequestError{400, "Недопустимое изменение сообщения."};
        store.editMessage(id, messageFromRequest(self, peer, input), revision);
        return json(QJsonObject{});
    }
    if (path == "/api/messages/pin") {
        if (!posting)
            return json(store.pinnedMessage(self, peer));
        const auto id = number(input.value("id"));
        const auto action = input.value("action");
        if (!id || (action != "set" && action != "clear"))
            throw RequestError{400, "Недопустимое действие с закреплённым сообщением."};
        store.setMessagePin(self, peer, id, action == "set");
        return json(store.pinnedMessage(self, peer));
    }
    if (!posting && path == "/api/outbox")
        return json(store.outbox(self));
    if (posting && path == "/api/outbox") {
        store.queueMessage(messageFromRequest(self, peer, input));
        return json(QJsonObject{});
    }
    if (posting && path == "/api/outbox/cancel") {
        store.cancelMessage(self, input.value("client_id"));
        return json(QJsonObject{});
    }
    if (posting && path == "/send")
        throw RequestError{403, "Для новых сообщений с шифрованием открой приложение «Переклик»."};
    if (posting && (path == "/delete" || path == "/api/messages/delete")) {
        const auto id = number(input.value("id"));
        if (!id) throw RequestError{400, "Некорректное сообщение."};
        store.deleteMessage(self, id);
        return successful(api, path == "/delete" ? "/thread?peer=" + QByteArray::number(peer) : "/");
    }
    if (!posting && path == "/confirm-delete") {
        const auto id = number(input.value("id"));
        if (!store.canDelete(self, peer, id))
            throw RequestError{404, "Сообщение недоступно для удаления."};
        return html(QString("<main class='login-card'><h2>Удалить сообщение?</h2>"
            "<p>Сообщение исчезнет у обоих участников.</p><form method='post' action='/delete'>"
            "<input type='hidden' name='id' value='%1'><input type='hidden' name='peer' value='%2'>"
            "<button>Удалить у обоих</button></form><a href='/thread?peer=%2'>Отмена</a></main>").arg(id).arg(peer), appearance);
    }
    if (!posting && (path == "/api/messages" || path == "/thread")) {
        const auto before = number(input.value("before"));
        const auto rows = store.history(self, peer, before);
        return api ? json(rows) : html(timeline(rows, self, peer, before), appearance, !before);
    }
    if (posting && path == "/appearance") {
        const auto value = input.contains("reset") ? QString() :
            input.value("theme") + '.' + input.value("accent") + '.' + input.value("size");
        return redirect(chatUrl(peer), "appearance=" + style(value.toLatin1()).toLatin1()
            + "; Path=/; Secure; SameSite=Strict; Max-Age=31536000");
    }
    if (!posting && path == "/") {
        const auto user = peer != self ? store.findAccount(peer) : std::nullopt;
        const auto peerName = user ? user->name : QString();
        return html(workspace(self, name, peer, peerName, store.contacts(self), input.value("panel"),
                              input.value("q"), appearance), appearance);
    }
    throw RequestError{404, "Страница не найдена."};
}

void ChatServer::rate(const QHttpServerRequest &request, const QString &action, int limit)
{
    // Для каждой операции и IP ведём отдельный счётчик с минутным окном.
    const qint64 cutoff = now();
    auto it = requestLimits.begin();
    while (it != requestLimits.end()) {
        if (it->first <= cutoff)
            it = requestLimits.erase(it);
        else
            ++it;
    }
    const QString key = request.remoteAddress().toString() + '/' + action;
    if (!requestLimits.contains(key) && requestLimits.size() >= 1024)
        throw RequestError{429, "Повторите попытку через минуту."};
    auto &entry = requestLimits[key];
    if (!entry.first) entry.first = cutoff + 60;
    if (entry.second >= limit) throw RequestError{429, "Повторите попытку через минуту."};
    ++entry.second;
}

Account ChatServer::registerAccount(const QString &name, const QString &password,
                                    const Fields &input, bool api)
{
    if (password.size() < 12)
        throw RequestError{400, "Пароль должен содержать от 12 символов."};
    if (!api && input.value("confirmation") != password)
        throw RequestError{400, "Пароли не совпадают."};

    Account account;
    account.name = name;
    account.salt = randomBytes(16);
    account.passwordHash = passwordHash(password, account.salt);
    return account;
}

Account ChatServer::checkLogin(const QString &name, const QString &password)
{
    const std::optional<Account> user = store.findAccount(name);
    // Даже для неизвестного имени выполняем PBKDF2, чтобы не пропускать дорогую операцию.
    QByteArray salt(16, '\0');
    if (user)
        salt = user->salt;
    const QByteArray calculated = passwordHash(password, salt);
    if (!user || !equalHash(calculated, user->passwordHash))
        throw RequestError{401, "Имя или пароль неверны."};
    return *user;
}

Response ChatServer::authenticate(const QHttpServerRequest &request, const Fields &input,
                                  const QByteArray &previous, bool api, bool registration)
{
    rate(request, "auth", 10);
    const QString name = username(input.value("name"));
    const QString password = input.value("password");
    if (!validName(name) || password.isEmpty() || password.size() > 256)
        throw RequestError{400, "Введите имя и пароль."};

    Account account;
    if (registration)
        account = registerAccount(name, password, input, api);
    else
        account = checkLogin(name, password);

    const QByteArray token = randomBytes(32).toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const qint64 currentTime = now();
    account = store.startSession(account, sessionDigest(previous), sessionDigest(token),
                                 currentTime, currentTime + SessionSeconds);

    const QByteArray value = sessionCookie(token, SessionSeconds);
    if (api)
        return json(QJsonObject{{"id", account.id}, {"name", name}}, 200, value);
    return redirect("/", value);
}
