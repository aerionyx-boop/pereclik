#include "chat_server.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QFile>
#include <QHttpServer>
#include <QHttpServerConfiguration>
#include <QSslCipher>
#include <QSslKey>
#include <QSslServer>
#include <QSslSocket>
#include <exception>
#ifndef Q_OS_WIN
#include <sys/stat.h>
#endif

namespace {
int runServer(QCoreApplication &app, const QCommandLineParser &options,
              const QSslConfiguration &tls, ChatServer &chat)
{
    QHttpServer http;
    auto limits = http.configuration();
    limits.setMaximumBodySize(ChatServer::MaxRequestBytes);
    limits.setMaximumUrlSize(4096);
    limits.setMaximumTotalHeaderSize(16384);
    http.setConfiguration(limits);
    using Method = QHttpServerRequest::Method;
    const auto handle = [&chat](const QHttpServerRequest &request) { return chat.handle(request); };
    for (const auto *path : {"/", "/style.css", "/auth.js", "/web-e2ee.mjs", "/sodium.mjs", "/thread", "/confirm-delete", "/api/session",
                            "/api/contacts", "/api/messages", "/api/messages/pin", "/api/keys", "/api/keys/self", "/api/outbox"})
        http.route(path, Method::Get, handle);
    for (const auto *path : {"/login", "/register", "/logout", "/find", "/send", "/delete", "/appearance",
                            "/api/login", "/api/register", "/api/logout", "/api/people/find", "/api/messages", "/api/messages/delete", "/api/keys",
                            "/api/outbox", "/api/outbox/cancel", "/api/dialogs", "/api/messages/edit", "/api/messages/pin"})
        http.route(path, Method::Post, handle);

    auto *listener = new QSslServer(&http);
    listener->setSslConfiguration(tls);
    bool validPort = false;
    const auto port = options.value("port").toUShort(&validPort);
    const QHostAddress address(options.value("host"));
    if (!validPort || address.isNull()) {
        qCritical("Укажите допустимый IP-адрес в --host и порт от 0 до 65535 в --port.");
        return 2;
    }
    if (!listener->listen(address, port)) {
        qCritical("Не удалось открыть %s:%u: %s", qPrintable(address.toString()), port,
                  qPrintable(listener->errorString()));
        return 1;
    }
    if (!http.bind(listener)) {
        qCritical("Не удалось подключить обработчик HTTPS.");
        return 1;
    }
    qInfo("HTTPS-сервер слушает %s:%u", qPrintable(address.toString()), listener->serverPort());
    return app.exec();
}
}

int main(int argc, char **argv)
{
#ifndef Q_OS_WIN
    umask(0077);
#endif
    QCoreApplication app(argc, argv);
    QCommandLineParser options;
    options.addHelpOption();
    options.addOptions({{"import-legacy", "Импортировать chat.dat в пустую базу и завершиться", "file"},
                        {"if-empty", "Пропустить импорт, если база уже заполнена"},
                        {"host", "Адрес сервера", "address", "0.0.0.0"},
                        {"port", "Порт", "port", "8787"},
                        {"cert", "Сертификат PEM", "file"}, {"key", "Ключ RSA PEM", "file"}});
    options.process(app);
    if (options.isSet("import-legacy")) {
        try {
            ChatStore store(qgetenv("PEREKLIK_DATABASE_URL"));
            store.importLegacy(options.value("import-legacy"), options.isSet("if-empty"));
            return 0;
        } catch (const std::exception &error) {
            qCritical("%s", error.what());
            return 1;
        }
    }
    if (!options.isSet("cert") || !options.isSet("key")) {
        qCritical("Для запуска HTTPS укажите --cert и --key.");
        return 2;
    }
    if (QSslSocket::availableBackends().contains("openssl"))
        QSslSocket::setActiveBackend("openssl");
    if (!QSslSocket::supportsSsl()) {
        qCritical("Не найдена поддержка TLS.");
        return 1;
    }
    auto tls = QSslConfiguration::defaultConfiguration();
    tls.setProtocol(QSsl::TlsV1_2OrLater);
    tls.setAllowedNextProtocols({QSslConfiguration::NextProtocolHttp1_1});
    const auto available = QSslConfiguration::supportedCiphers();
    const QStringList cipherNames = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305"};
    QList<QSslCipher> ciphers;
    for (const auto &cipher : available)
        if (cipherNames.contains(cipher.name()))
            ciphers.append(cipher);
    if (ciphers.isEmpty()) {
        qCritical("TLS-бэкенд не поддерживает нужные шифры.");
        return 1;
    }
    tls.setCiphers(ciphers);
    tls.setLocalCertificateChain(QSslCertificate::fromPath(options.value("cert")));
    QFile key(options.value("key"));
    if (!key.open(QIODevice::ReadOnly)) {
        qCritical("Не удалось открыть закрытый ключ TLS.");
        return 1;
    }
    tls.setPrivateKey(QSslKey(&key, QSsl::Rsa));
    if (tls.localCertificate().isNull() || tls.privateKey().isNull()) {
        qCritical("Не удалось прочитать сертификат или закрытый ключ TLS.");
        return 1;
    }
    try {
        ChatStore store(qgetenv("PEREKLIK_DATABASE_URL"));
        ChatServer chat(store);
        return runServer(app, options, tls, chat);
    } catch (const std::exception &error) {
        qCritical("%s", error.what());
        return 1;
    }
}
