#include "e2ee.h"

#include <QCryptographicHash>
#include <QDataStream>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QPasswordDigestor>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSslCertificate>
#include <QSslSocket>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <QUrl>
#include <QUuid>
#include <optional>

namespace {
const QByteArray cookieName = "__Host-linea_session";
const QString text = QStringLiteral("Первое сообщение в локальной сети.");

QString peerPath(const QString &path, qint64 peer)
{
    return path + "?peer=" + QString::number(peer);
}

QString messageId()
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces);
}

struct AccountSession {
    qint64 id = 0;
    QByteArray token;
};

struct Reply {
    int status;
    QByteArray body;
    QByteArray cookie;
    QByteArray contentSecurityPolicy;
    QString error;

    QJsonObject object() const { return QJsonDocument::fromJson(body).object(); }
    QJsonArray array() const { return QJsonDocument::fromJson(body).array(); }
};
}

class SecurityLanTest final : public QObject {
    Q_OBJECT

private slots:
    void initTestCase()
    {
        serverPath = qEnvironmentVariable("PEREKLIK_TEST_SERVER");
        QVERIFY2(QFile::exists(serverPath), "PEREKLIK_TEST_SERVER must point to the server executable.");
        QVERIFY(temporary.isValid());
        QVERIFY(postgres.isValid());
        for (const auto *program : {"initdb", "pg_ctl", "createdb", "psql"})
            QVERIFY2(!QStandardPaths::findExecutable(program).isEmpty(), "PostgreSQL binaries must be on PATH.");
        QVERIFY2(runTool("initdb", {"-D", postgres.filePath("data"), "--auth-local=peer",
            "--auth-host=scram-sha-256", "--encoding=UTF8", "--locale=C"}),
            pgOutput.constData());
        QVERIFY2(runTool("pg_ctl", {"-D", postgres.filePath("data"), "-l", postgres.filePath("server.log"),
            "-o", "-c listen_addresses='' -k " + postgres.path(), "-w", "start"}), pgOutput.constData());

        const QString openssl = QStandardPaths::findExecutable("openssl");
        QVERIFY2(!openssl.isEmpty(), "OpenSSL is required to generate temporary test certificates.");
        if (QSslSocket::availableBackends().contains("openssl"))
            QVERIFY(QSslSocket::setActiveBackend("openssl"));
        QVERIFY(QSslSocket::supportsSsl());

        QFile settings(temporary.filePath("openssl.cnf"));
        QVERIFY(settings.open(QIODevice::WriteOnly));
        const QByteArray config =
            "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=extensions\n"
            "[dn]\nCN=127.0.0.1\n"
            "[extensions]\n"
            "basicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=IP:127.0.0.1\n";
        QCOMPARE(settings.write(config), config.size());
        settings.close();

        certificatePath = temporary.filePath("server.pem");
        keyPath = temporary.filePath("server.key");
        QProcess generator;
        generator.setProcessChannelMode(QProcess::MergedChannels);
        generator.start(openssl, {"req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-sha256", "-config", settings.fileName(), "-keyout", keyPath, "-out", certificatePath});
        QVERIFY2(generator.waitForFinished(15000), qPrintable(generator.errorString()));
        QVERIFY2(generator.exitStatus() == QProcess::NormalExit && generator.exitCode() == 0,
            generator.readAll().constData());

        const auto certificates = QSslCertificate::fromPath(certificatePath);
        QCOMPARE(certificates.size(), 1);
        tls = QSslConfiguration::defaultConfiguration();
        tls.setCaCertificates(certificates);
        tls.setProtocol(QSsl::TlsV1_2OrLater);
        network.setProxy(QNetworkProxy::NoProxy);
        server.setProcessChannelMode(QProcess::MergedChannels);
    }

    void init()
    {
        dataDirectory = temporary.filePath(QTest::currentTestFunction());
        QVERIFY(QDir().mkpath(dataDirectory));
        databaseName = QString::fromLatin1(QTest::currentTestFunction()).toLower();
        QVERIFY2(runTool("createdb", {"--maintenance-db=postgres", databaseName}), pgOutput.constData());
        QVERIFY2(startServer(), qPrintable(QString::fromUtf8(serverLog)));
    }

    void cleanup() { stopServer(); }
    void cleanupTestCase()
    {
        if (QFile::exists(postgres.filePath("data/postmaster.pid")))
            QVERIFY2(runTool("pg_ctl", {"-D", postgres.filePath("data"), "-m", "fast", "-w", "stop"}), pgOutput.constData());
    }

    void https()
    {
        for (const auto version : {QSsl::TlsV1_2, QSsl::TlsV1_3}) {
            QSslSocket socket;
            auto config = tls;
            config.setProtocol(version);
            socket.setSslConfiguration(config);
            socket.connectToHostEncrypted("127.0.0.1", origin.port());
            QVERIFY2(socket.waitForEncrypted(4000), qPrintable(socket.errorString()));
            QCOMPARE(socket.sessionProtocol(), version);
        }

        QSslSocket untrusted;
        auto config = tls;
        config.setCaCertificates({});
        untrusted.setSslConfiguration(config);
        untrusted.connectToHostEncrypted("127.0.0.1", origin.port());
        QVERIFY(!untrusted.waitForEncrypted(4000));
        QVERIFY(!untrusted.sslHandshakeErrors().isEmpty());

        QProcess withoutTls;
        withoutTls.start(serverPath, {"--port", "0"});
        QVERIFY(withoutTls.waitForFinished(4000));
        QCOMPARE(withoutTls.exitStatus(), QProcess::NormalExit);
        QCOMPARE(withoutTls.exitCode(), 2);

        const auto signIn = request("/", 200);
        QVERIFY(signIn.body.contains("Переклик"));
        QVERIFY(signIn.body.contains("<script src='/auth.js' defer>"));
        const auto passwordScript = request("/auth.js", 200);
        QVERIFY(passwordScript.body.contains("updatePasswordVisibility"));
        QCOMPARE(request("/api/session", 401).status, 401);
    }

    void accountSession()
    {
        const auto registered = authenticate("/api/register", "alice");
        QVERIFY(registered.id > 0);
        const auto landing = request("/", 200, registered.token);
        QVERIFY(landing.body.contains("<script type='module' src='/web-e2ee.mjs'>"));
        QVERIFY(!landing.body.contains("data-peer="));
        QVERIFY(landing.contentSecurityPolicy.contains("'wasm-unsafe-eval'"));

        QCOMPARE(request("/api/session", 200, registered.token).object().value("id").toInteger(), registered.id);
        const auto loggedIn = authenticate("/api/login", "alice", registered.token);
        QCOMPARE(loggedIn.id, registered.id);
        QVERIFY(loggedIn.token != registered.token);
        request("/api/session", 401, registered.token);

        const auto loggedOut = request("/api/logout", 200, loggedIn.token, QJsonObject{});
        QVERIFY(loggedOut.cookie.toLower().contains("max-age=0"));
        request("/api/session", 401, loggedIn.token);
    }

    // Старый файл переносится в PostgreSQL вместе с аккаунтами и историей.
    void previousStorage()
    {
        stopServer();
        QFile snapshot(QDir(dataDirectory).filePath("chat.dat"));
        QVERIFY(snapshot.open(QIODevice::WriteOnly));
        const QByteArray salt = "test salt only..";
        const auto passwordHash = QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha256,
            "test passphrase 2026", salt, 600000, 32);
        const auto oldToken = QByteArray(32, 't').toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        QDataStream format(&snapshot);
        format.setVersion(QDataStream::Qt_6_0);
        format.writeRawData("PEREKLIK", 8);
        format << quint32(1) << quint32(2)
               << qint64(1) << QString("alice") << salt << passwordHash << QString()
               << qint64(2) << QString("bob") << salt << passwordHash << QString()
               << quint32(1) << QCryptographicHash::hash(oldToken, QCryptographicHash::Sha256)
               << qint64(1) << (QDateTime::currentSecsSinceEpoch() + 3600)
               << quint32(1) << qint64(1) << qint64(2) << qint64(1) << QString("Старая переписка")
               << messageId() << QDateTime::currentSecsSinceEpoch() << false << quint32(0);
        QCOMPARE(format.status(), QDataStream::Ok);
        snapshot.close();

        QVERIFY2(runTool(serverPath, {"--import-legacy", snapshot.fileName()}), pgOutput.constData());
        QVERIFY(!runTool(serverPath, {"--import-legacy", snapshot.fileName()}));
        QVERIFY2(runTool(serverPath, {"--import-legacy", snapshot.fileName(), "--if-empty"}), pgOutput.constData());
        QVERIFY2(startServer(), qPrintable(QString::fromUtf8(serverLog)));
        request("/api/session", 401, oldToken);
        const auto updated = authenticate("/api/login", "alice");
        QCOMPARE(updated.id, 1);
        request("/api/session", 200, updated.token);
        const auto dialogs = request("/api/contacts", 200, updated.token).array();
        QCOMPARE(dialogs.size(), 1);
        QCOMPARE(dialogs.first().toObject().value("unread").toInt(), 0);
        const auto history = request(peerPath("/api/messages", 2), 200, updated.token).array();
        QCOMPARE(history.first().toObject().value("body").toString(), QString("Старая переписка"));
    }

    // Два участника переписываются, а третий не может читать или менять их сообщения.
    void messages()
    {
        const auto alice = authenticate("/api/register", "alice");
        const auto bob = authenticate("/api/register", "bob");
        const auto carol = authenticate("/api/register", "carol");
        QVERIFY(alice.id > 0 && bob.id > 0 && carol.id > 0);

        EndToEndKey aliceKey, bobKey;
        QVERIFY(aliceKey.unlock(temporary.filePath("alice.key"), EndToEndKey::randomPassphrase(), true));
        QVERIFY(bobKey.unlock(temporary.filePath("bob.key"), EndToEndKey::randomPassphrase(), true));
        publish(alice, aliceKey);
        publish(bob, bobKey);
        request("/api/logout", 200, bob.token, QJsonObject{});

        const auto found = request("/api/people/find", 200, alice.token, QJsonObject{{"name", "@bob"}});
        QCOMPARE(found.object().value("id").toInteger(), bob.id);
        const auto key = request(peerPath("/api/keys", bob.id) + "&name=bob", 200, alice.token);
        QCOMPARE(key.object().value("public_key").toString(), bobKey.publicValue());

        const auto id = messageId();
        const auto encrypted = aliceKey.encrypt(bobKey.publicValue(), alice.id, bob.id, id, text);
        QVERIFY(!encrypted.isEmpty());
        request("/api/messages", 400, alice.token, QJsonObject{{"peer", bob.id}, {"client_id", id}, {"body", text}});
        const QJsonObject outgoing{{"peer", bob.id}, {"client_id", id}, {"body", encrypted}};
        const auto sent = request("/api/messages", 200, alice.token, outgoing);
        const auto storedMessageId = sent.object().value("id").toInteger();
        QVERIFY(storedMessageId > 0);
        QCOMPARE(request("/api/messages", 200, alice.token, outgoing).object(), sent.object());
        const auto sentHistory = peerPath("/api/messages", bob.id);
        QVERIFY(!request(sentHistory, 200, alice.token).array().first().toObject()["read"].toBool(true));

        const auto browserChat = request(peerPath("/", bob.id), 200, alice.token);
        QVERIFY(browserChat.body.contains("id='web-send' disabled"));
        QVERIFY(browserChat.body.contains("/web-e2ee.mjs"));
        QVERIFY(browserChat.body.contains("id='search-chat'"));
        QVERIFY(browserChat.body.contains("id='message-menu'"));
        QVERIFY(browserChat.body.contains("id='open-emoji'"));
        QVERIFY(browserChat.body.contains("id='queued-chats'"));
        QVERIFY(browserChat.body.contains("data-section='archive'"));
        QVERIFY(browserChat.body.contains("data-section='contacts'"));
        QVERIFY(browserChat.body.contains("id='dialog-actions'"));
        QVERIFY(browserChat.body.contains("id='reply-message'"));
        QVERIFY(browserChat.body.contains("id='forward-message'"));
        QVERIFY(browserChat.body.contains("id='pin-bar'"));

        request("/api/dialogs", 200, alice.token, QJsonObject{{"peer", carol.id}, {"action", "contact"}, {"value", 1}});
        request("/api/dialogs", 200, alice.token, QJsonObject{{"peer", carol.id}, {"action", "pin"}, {"value", 1}});
        request("/api/dialogs", 200, alice.token, QJsonObject{{"peer", bob.id}, {"action", "archive"}, {"value", 1}});

        stopServer();
        QVERIFY2(startServer(), qPrintable(QString::fromUtf8(serverLog)));

        const auto loggedInBob = authenticate("/api/login", "bob");
        QCOMPARE(loggedInBob.id, bob.id);
        const auto contacts = request("/api/contacts", 200, loggedInBob.token).array();
        QCOMPARE(contacts.size(), 1);
        QCOMPARE(contacts.first().toObject().value("id").toInteger(), alice.id);
        QCOMPARE(contacts.first().toObject().value("unread").toInt(), 1);
        QVERIFY(!contacts.first().toObject().value("archived").toBool());
        const auto aliceDialogs = request("/api/contacts", 200, alice.token).array();
        QCOMPARE(aliceDialogs.size(), 2);
        QCOMPARE(aliceDialogs[0].toObject().value("id").toInteger(), carol.id);
        QVERIFY(aliceDialogs[0].toObject().value("contact").toBool());
        QVERIFY(aliceDialogs[0].toObject().value("pinned").toBool());
        QVERIFY(aliceDialogs[1].toObject().value("archived").toBool());

        const auto history = peerPath("/api/messages", alice.id);
        const auto received = request(history, 200, loggedInBob.token).array();
        QCOMPARE(received.size(), 1);
        const auto message = received.first().toObject();
        QVERIFY(message.value("encrypted").toBool());
        QCOMPARE(message.value("client_id").toString(), id);
        QCOMPARE(message.value("body").toString(), encrypted);
        QCOMPARE(bobKey.decrypt(aliceKey.publicValue(), alice.id, bob.id, id, encrypted), text);

        request("/api/dialogs", 404, loggedInBob.token,
            QJsonObject{{"peer", carol.id}, {"action", "read"}, {"value", storedMessageId}});
        const QJsonObject markRead{{"peer", alice.id}, {"action", "read"}, {"value", storedMessageId}};
        request("/api/dialogs", 200, loggedInBob.token, markRead);
        request("/api/dialogs", 200, loggedInBob.token, markRead);
        stopServer();
        QVERIFY2(startServer(), qPrintable(QString::fromUtf8(serverLog)));
        const auto readDialogs = request("/api/contacts", 200, loggedInBob.token).array();
        QCOMPARE(readDialogs.first().toObject().value("unread").toInt(), 0);
        QCOMPARE(readDialogs.first().toObject().value("read_through").toInteger(), storedMessageId);
        QVERIFY(request(sentHistory, 200, alice.token).array().first().toObject()["read"].toBool());

        const auto ownKey = request("/api/keys/self", 200, alice.token);
        QCOMPARE(ownKey.object().value("public_key").toString(), aliceKey.publicValue());
        QVERIFY(request(peerPath("/api/messages", bob.id), 200, carol.token).array().isEmpty());

        QVERIFY2(runTool("psql", {"-XAt", "-v", "ON_ERROR_STOP=1",
            "-c", "SELECT encode(body, 'hex') FROM messages WHERE id = " + QString::number(storedMessageId)}),
            pgOutput.constData());
        QCOMPARE(QByteArray::fromHex(pgOutput.trimmed()), encrypted.toUtf8());

        const QString editText = "Изменённый текст";
        const auto editCipher = aliceKey.encrypt(bobKey.publicValue(), alice.id, bob.id, id, editText);
        const QJsonObject edit{{"peer", bob.id}, {"id", storedMessageId}, {"client_id", id}, {"edited", 0}, {"body", editCipher}};
        auto attemptedEdit = edit;
        attemptedEdit.insert("peer", alice.id);
        request("/api/messages/edit", 404, loggedInBob.token, attemptedEdit);
        request("/api/messages/edit", 200, alice.token, edit);
        request("/api/messages/edit", 200, alice.token, edit);
        attemptedEdit = edit;
        attemptedEdit.insert("body", encrypted);
        request("/api/messages/edit", 409, alice.token, attemptedEdit);

        const QJsonObject pin{{"peer", alice.id}, {"id", storedMessageId}, {"action", "set"}};
        request("/api/messages/pin", 404, carol.token, pin);
        request("/api/messages/pin", 200, loggedInBob.token, pin);
        QVERIFY(request(peerPath("/api/messages/pin", alice.id), 200, carol.token).object().isEmpty());
        stopServer();
        QVERIFY2(startServer(), qPrintable(QString::fromUtf8(serverLog)));
        const auto pinned = request(peerPath("/api/messages/pin", bob.id), 200, alice.token).object();
        QCOMPARE(pinned.value("id").toInteger(), storedMessageId);
        QVERIFY(pinned.value("edited").toInteger() > 0);
        QCOMPARE(bobKey.decrypt(aliceKey.publicValue(), alice.id, bob.id, id, pinned.value("body").toString()), editText);
        QCOMPARE(request(history, 200, loggedInBob.token).array().first().toObject(), pinned);
        auto unpin = pin;
        unpin.insert("action", "clear");
        request("/api/messages/pin", 200, loggedInBob.token, unpin);
        QVERIFY(request(peerPath("/api/messages/pin", bob.id), 200, alice.token).object().isEmpty());
        request("/api/messages/pin", 200, loggedInBob.token, pin);

        const QJsonObject deletion{{"id", storedMessageId}};
        request("/api/messages/delete", 404, loggedInBob.token, deletion);
        request("/api/messages/delete", 200, alice.token, deletion);
        QVERIFY(request(history, 200, loggedInBob.token).array().isEmpty());
        QVERIFY(request(peerPath("/api/messages/pin", bob.id), 200, alice.token).object().isEmpty());
    }

    // Очередь переживает отмену, публикацию ключа и повторные запросы доставки.
    void outbox()
    {
        const auto alice = authenticate("/api/register", "alice");
        const auto bob = authenticate("/api/register", "bob");
        QVERIFY(alice.id > 0 && bob.id > 0);

        EndToEndKey aliceKey, bobKey;
        QVERIFY(aliceKey.unlock(temporary.filePath("outbox-alice.key"), EndToEndKey::randomPassphrase(), true));
        QVERIFY(bobKey.unlock(temporary.filePath("outbox-bob.key"), EndToEndKey::randomPassphrase(), true));
        publish(alice, aliceKey);

        const auto id = messageId();
        const auto draft = aliceKey.encrypt(aliceKey.publicValue(), alice.id, bob.id, "outbox/" + id, text);
        QVERIFY(!draft.isEmpty());
        QJsonObject queued{{"peer", bob.id}, {"client_id", id}, {"body", draft}};
        request("/api/outbox", 200, alice.token, queued);
        request("/api/outbox", 200, alice.token, queued);

        const auto cancelledId = messageId();
        const auto cancelledDraft = aliceKey.encrypt(aliceKey.publicValue(), alice.id, bob.id, "outbox/" + cancelledId, text);
        QVERIFY(!cancelledDraft.isEmpty());
        const QJsonObject cancelled{{"peer", bob.id}, {"client_id", cancelledId}, {"body", cancelledDraft}};
        request("/api/outbox", 200, alice.token, cancelled);
        request("/api/outbox/cancel", 200, alice.token, QJsonObject{{"client_id", cancelledId}});

        stopServer();
        QVERIFY2(startServer(), qPrintable(QString::fromUtf8(serverLog)));
        const auto waiting = request("/api/outbox", 200, alice.token).array();
        QCOMPARE(waiting.size(), 1);
        const auto queuedDialogs = request("/api/contacts", 200, alice.token).array();
        QCOMPARE(queuedDialogs.size(), 1);
        QVERIFY(queuedDialogs.first().toObject().value("pending").toBool());
        const auto pending = waiting.first().toObject();
        QCOMPARE(pending.value("client_id").toString(), id);
        QVERIFY(pending.value("public_key").toString().isEmpty());
        QCOMPARE(pending.value("body").toString(), draft);
        const auto history = peerPath("/api/messages", alice.id);
        QVERIFY(request(history, 200, bob.token).array().isEmpty());

        publish(bob, bobKey);
        const auto ready = request("/api/outbox", 200, alice.token).array();
        QCOMPARE(ready.size(), 1);
        const auto key = ready.first().toObject().value("public_key").toString();
        QCOMPARE(key, bobKey.publicValue());
        const auto restored = aliceKey.decrypt(aliceKey.publicValue(), alice.id, bob.id, "outbox/" + id, draft);
        QCOMPARE(restored, text);
        const auto encrypted = aliceKey.encrypt(key, alice.id, bob.id, id, restored);
        QVERIFY(!encrypted.isEmpty());
        queued.insert("body", encrypted);
        queued.insert("queued", 1);
        request("/api/messages", 200, alice.token, queued);
        QVERIFY(request("/api/outbox", 200, alice.token).array().isEmpty());
        const auto sentDialogs = request("/api/contacts", 200, alice.token).array();
        QCOMPARE(sentDialogs.size(), 1);
        QVERIFY(!sentDialogs.first().toObject().value("pending").toBool());

        const auto received = request(history, 200, bob.token).array();
        QCOMPARE(received.size(), 1);
        const auto body = received.first().toObject().value("body").toString();
        QCOMPARE(bobKey.decrypt(aliceKey.publicValue(), alice.id, bob.id, id, body), text);
    }

private:
    QTemporaryDir temporary;
    QTemporaryDir postgres{"/tmp/pereklik-postgres-test.XXXXXX"};
    QProcess server;
    QNetworkAccessManager network;
    QSslConfiguration tls;
    QString serverPath;
    QString dataDirectory;
    QString databaseName;
    QString certificatePath;
    QString keyPath;
    QByteArray serverLog;
    QByteArray pgOutput;
    QUrl origin;

    QProcessEnvironment databaseEnvironment() const
    {
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.remove("PEREKLIK_DATABASE_URL");
        environment.remove("PGUSER");
        environment.remove("PGSERVICE");
        environment.remove("PGHOSTADDR");
        environment.insert("PGHOST", postgres.path());
        environment.insert("PGPORT", "5432");
        environment.insert("PGDATABASE", databaseName.isEmpty() ? QString("postgres") : databaseName);
        return environment;
    }

    bool runTool(const QString &path, const QStringList &arguments)
    {
        QProcess tool;
        tool.setProcessEnvironment(databaseEnvironment());
        tool.setProcessChannelMode(QProcess::MergedChannels);
        tool.start(path, arguments);
        const bool finished = tool.waitForFinished(30000);
        pgOutput = tool.readAll();
        if (!finished) pgOutput += tool.errorString().toUtf8();
        return finished && tool.exitStatus() == QProcess::NormalExit && tool.exitCode() == 0;
    }

    bool startServer()
    {
        serverLog.clear();
        server.setProcessEnvironment(databaseEnvironment());
        server.start(serverPath, {"--host", "127.0.0.1", "--port", "0",
            "--cert", certificatePath, "--key", keyPath});
        if (!server.waitForStarted(4000)) {
            serverLog = server.errorString().toUtf8();
            return false;
        }

        const QRegularExpression listening(R"(127\.0\.0\.1:(\d+))");
        QElapsedTimer timeout;
        timeout.start();
        while (server.state() != QProcess::NotRunning && timeout.elapsed() < 6000) {
            server.waitForReadyRead(200);
            serverLog += server.readAll();
            const auto port = listening.match(QString::fromUtf8(serverLog)).captured(1).toUShort();
            if (port > 0) {
                origin = QUrl("https://127.0.0.1:" + QString::number(port));
                return true;
            }
        }
        serverLog += server.readAll();
        return false;
    }

    void stopServer()
    {
        if (server.state() == QProcess::NotRunning)
            return;
        server.terminate();
        if (!server.waitForFinished(1000)) {
            server.kill();
            server.waitForFinished(4000);
        }
    }

    Reply request(const QString &path, int expected, const QByteArray &token = {},
                  const std::optional<QJsonObject> &data = std::nullopt)
    {
        QNetworkRequest request(origin.resolved(QUrl(path)));
        request.setSslConfiguration(tls);
        request.setTransferTimeout(5000);
        request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
        if (!token.isEmpty())
            request.setRawHeader("Cookie", cookieName + '=' + token);
        if (data) {
            request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
            request.setRawHeader("X-Local-Chat", "1");
            request.setRawHeader("Origin", origin.toEncoded());
        }
        auto *reply = data ? network.post(request, QJsonDocument(*data).toJson(QJsonDocument::Compact))
                           : network.get(request);
        QEventLoop loop;
        connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        if (!reply->isFinished())
            loop.exec();
        const Reply result{reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(),
            reply->readAll(), reply->rawHeader("Set-Cookie"), reply->rawHeader("Content-Security-Policy"),
            reply->errorString()};
        reply->deleteLater();
        if (result.status != expected) {
            const auto failure = QString("%1: expected HTTP %2, got %3 (%4)")
                .arg(path).arg(expected).arg(result.status).arg(result.error);
            QTest::qFail(qPrintable(failure), __FILE__, __LINE__);
        }
        return result;
    }

    AccountSession authenticate(const QString &path, const QString &name, const QByteArray &previous = {})
    {
        const auto response = request(path, 200, previous,
            QJsonObject{{"name", name}, {"password", "test passphrase 2026"}});
        const auto cookie = response.cookie;
        const auto attributes = cookie.toLower();
        const auto value = cookie.split(';').value(0).mid(cookieName.size() + 1);
        if (!cookie.startsWith(cookieName + '=') || value.size() != 43 || !attributes.contains("httponly")
            || !attributes.contains("secure") || !attributes.contains("samesite=strict")
            || !attributes.contains("path=/") || attributes.contains("domain=")) {
            QTest::qFail("Expected a secure host-only session cookie.", __FILE__, __LINE__);
            return {};
        }
        return {response.object().value("id").toInteger(), value};
    }

    void publish(const AccountSession &account, const EndToEndKey &key)
    {
        request("/api/keys", 200, account.token, QJsonObject{{"public_key", key.publicValue()}});
    }
};

QTEST_GUILESS_MAIN(SecurityLanTest)
#include "security_lan.moc"
