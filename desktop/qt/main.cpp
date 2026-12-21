#include "chatstyle.h"
#include "history.h"
#include "protocol.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDialog>
#include <QHash>
#include <QFile>
#include <QFileDialog>
#include <QInputDialog>
#include <QLabel>
#include <QListWidget>
#include <QLockFile>
#include <QSettings>
#include <QShortcut>
#include <QStackedLayout>
#include <QStandardPaths>
#include <QFormLayout>
#include <QHostAddress>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslSocket>
#include <QTcpServer>
#include <QTextCursor>
#include <QTextBlockFormat>
#include <QTextCharFormat>
#include <QTextEdit>
#include <QTextDocument>
#include <QTimer>
#include <QUuid>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>

namespace {
using ChatProtocol::MaxMessageBytes;
using ChatProtocol::MaxFrameBytes;
constexpr qsizetype MaxPendingMessages = 32;

QSslConfiguration readIdentity(const QString &caPath, const QString &certificatePath,
                               const QString &keyPath)
{
    if (caPath.isEmpty() || certificatePath.isEmpty() || keyPath.isEmpty())
        return {};
    const auto trusted = QSslCertificate::fromPath(caPath);
    const auto identity = QSslCertificate::fromPath(certificatePath);
    QFile keyFile(keyPath);
    if (trusted.isEmpty() || identity.isEmpty() || !keyFile.open(QIODevice::ReadOnly))
        return {};
    const QSslKey key(&keyFile, QSsl::Rsa);
    if (key.isNull())
        return {};
    auto tls = QSslConfiguration::defaultConfiguration();
    tls.setProtocol(QSsl::TlsV1_2OrLater);
    tls.setCaCertificates(trusted);
    tls.setLocalCertificateChain(identity);
    tls.setPrivateKey(key);
    tls.setPeerVerifyMode(QSslSocket::VerifyPeer);
    return tls;
}

class Listener final : public QTcpServer {
public:
    std::function<void(qintptr)> onConnection;

protected:
    void incomingConnection(qintptr descriptor) override { onConnection(descriptor); }
};

class Messenger final : public QWidget {
public:
    explicit Messenger(const QSslConfiguration &configuration, const QString &dataDirectory = {})
        : tls(configuration), archive(QDir(dataDirectory).filePath("history.bin")), dataRoot(dataDirectory),
          settingsPath(QDir(dataDirectory).filePath("settings.ini")), persistent(!dataDirectory.isEmpty())
    {
        setWindowTitle(QStringLiteral("Защищённый мессенджер"));
        setObjectName("messenger");
        setStyleSheet(QString::fromLatin1(ChatStyle::Sheet));
        resize(1040, 650);
        setMinimumSize(740, 430);

        auto *shell = new QHBoxLayout(this);
        shell->setContentsMargins(16, 16, 16, 16);
        shell->setSpacing(16);
        auto *sidebarCard = new QWidget(this);
        sidebarCard->setObjectName("sidebar");
        sidebarCard->setMinimumWidth(210);
        sidebarCard->setMaximumWidth(300);
        auto *sidebar = new QVBoxLayout(sidebarCard);
        sidebar->setContentsMargins(14, 18, 14, 14);
        auto *sidebarTitle = new QLabel(QStringLiteral("Чаты"), sidebarCard);
        auto sidebarFont = sidebarTitle->font();
        sidebarFont.setPointSize(20);
        sidebarFont.setBold(true);
        sidebarTitle->setFont(sidebarFont);
        sidebar->addWidget(sidebarTitle);
        dialogFilter.setPlaceholderText(QStringLiteral("Найти диалог"));
        dialogFilter.setClearButtonEnabled(true);
        sidebar->addWidget(&dialogFilter);
        dialogList.setMouseTracking(true);
        dialogList.setItemDelegate(new ChatStyle::DialogDelegate(&dialogList));
        sidebar->addWidget(&dialogList, 1);
        newDialog.setObjectName("primary");
        sidebar->addWidget(&newDialog);
        connect(&dialogFilter, &QLineEdit::textChanged, this, [this](const QString &query) {
            for (int row = 0; row < dialogList.count(); ++row) {
                auto *item = dialogList.item(row);
                item->setHidden(!item->text().contains(query.trimmed(), Qt::CaseInsensitive));
            }
        });

        auto *panel = new QWidget(this);
        panel->setObjectName("chatPanel");
        auto *layout = new QVBoxLayout(panel);
        shell->addWidget(sidebarCard, 1);
        shell->addWidget(panel, 3);
        layout->setContentsMargins(20, 20, 20, 20);
        layout->setSpacing(10);
        auto *title = &chatTitle;
        auto titleFont = title->font();
        titleFont.setPointSize(20);
        titleFont.setBold(true);
        title->setFont(titleFont);
        auto *heading = new QHBoxLayout;
        heading->addWidget(title, 1);
        heading->addWidget(&searchButton);
        auto *networkToggle = new QPushButton(QStringLiteral("Подключение"), panel);
        networkToggle->setCheckable(true);
        heading->addWidget(networkToggle);
        layout->addLayout(heading);
        layout->addWidget(&status);
        auto *networkPanel = new QWidget(panel);
        auto *network = new QVBoxLayout(networkPanel);
        network->setContentsMargins(0, 0, 0, 6);
        auto *form = new QFormLayout;
        form->addRow(QStringLiteral("Адрес собеседника"), &host);
        form->addRow(QStringLiteral("Порт"), &port);
        host.setText(QStringLiteral("127.0.0.1"));
        port.setRange(1024, 65535);
        port.setValue(42424);
        network->addLayout(form);
        auto *connection = new QHBoxLayout;
        connection->addWidget(&listenButton);
        connection->addWidget(&connectButton);
        connection->addWidget(&disconnectButton);
        connection->addWidget(&settingsButton);
        network->addLayout(connection);
        layout->addWidget(networkPanel);
        networkPanel->hide();
        connect(networkToggle, &QPushButton::toggled, networkPanel, &QWidget::setVisible);
        if (tls.isNull())
            networkToggle->setChecked(true);

        auto *transcript = new QStackedLayout;
        transcript->setStackingMode(QStackedLayout::StackAll);
        history.setObjectName("transcript");
        transcript->addWidget(&history);
        emptyChat.setObjectName("emptyChat");
        emptyChat.setAttribute(Qt::WA_TransparentForMouseEvents);
        transcript->addWidget(&emptyChat);
        transcript->setAlignment(&emptyChat, Qt::AlignCenter);
        transcript->setCurrentWidget(&emptyChat);
        layout->addLayout(transcript, 1);
        connect(&history, &QTextEdit::textChanged, &emptyChat,
            [this] { emptyChat.setVisible(history.document()->isEmpty()); });
        history.document()->setDocumentMargin(18);
        auto *composer = new QHBoxLayout;
        composer->addWidget(&message, 1);
        sendButton.setObjectName("primary");
        composer->addWidget(&sendButton);
        layout->addLayout(composer);
        deliveryStatus.setObjectName("deliveryStatus");
        status.setObjectName("status");
        layout->addWidget(&deliveryStatus);
        connect(&searchButton, &QPushButton::clicked, this, [this] { searchHistory(); });
        auto *searchShortcut = new QShortcut(QKeySequence::Find, this);
        connect(searchShortcut, &QShortcut::activated, &searchButton, &QPushButton::click);
        history.setReadOnly(true);
        history.document()->setMaximumBlockCount(1000);
        message.setPlaceholderText(QStringLiteral("Сообщение"));
        message.setMaxLength(MaxMessageBytes);
        if (persistent) {
            QSettings settings(settingsPath, QSettings::IniFormat);
            const auto ids = settings.value("dialogs/ids").toStringList();
            addDialogItem("default", QStringLiteral("Основной диалог"));
            for (const QString &id : ids) {
                const QUuid uuid(id);
                if (!uuid.isNull() && uuid.toString(QUuid::WithoutBraces) == id)
                    addDialogItem(id, settings.value(dialogKey(id, "name"), id).toString());
            }
            const QString last = settings.value("dialogs/selected", "default").toString();
            int initial = 0;
            for (int row = 0; row < dialogList.count(); ++row)
                if (dialogList.item(row)->data(Qt::UserRole).toString() == last)
                    initial = row;
            connect(&dialogList, &QListWidget::currentItemChanged, this,
                [this](QListWidgetItem *item) { if (item) openDialog(*item); });
            dialogList.setCurrentRow(initial);
            connect(&newDialog, &QPushButton::clicked, this, [this] { createDialog(); });
        } else {
            chatTitle.setText(QStringLiteral("Переписка"));
        }
        connect(&settingsButton, &QPushButton::clicked, this, [this] { configureIdentity(); });

        listener.onConnection = [this](qintptr descriptor) {
            auto *peer = new QSslSocket(this);
            if (!peer->setSocketDescriptor(descriptor)) {
                addLine(QStringLiteral("Не удалось принять подключение."));
                peer->deleteLater();
                return;
            }
            if (socket) {
                peer->abort();
                peer->deleteLater();
                return;
            }
            attach(peer);
            peer->startServerEncryption();
        };

        connect(&listenButton, &QPushButton::clicked, this, [this] {
            rememberConnection();
            if (listener.listen(QHostAddress::AnyIPv4, port.value())) {
                QStringList addresses;
                for (const auto &address : QNetworkInterface::allAddresses())
                    if (address.protocol() == QAbstractSocket::IPv4Protocol && !address.isLoopback())
                        addresses.append(address.toString());
                addresses.removeDuplicates();
                if (addresses.isEmpty())
                    addresses.append(QStringLiteral("127.0.0.1"));
                addLine(QStringLiteral("Адреса для подключения: %1. Порт: %2.")
                    .arg(addresses.join(QStringLiteral(", "))).arg(port.value()));
            } else {
                addLine(QStringLiteral("Не удалось открыть порт. ") + listener.errorString());
            }
            updateControls();
        });
        connect(&connectButton, &QPushButton::clicked, this, [this] {
            const QString address = host.text().trimmed();
            if (address.isEmpty()) {
                addLine(QStringLiteral("Введите адрес собеседника."));
                return;
            }
            rememberConnection();
            auto *peer = new QSslSocket(this);
            attach(peer);
            peer->connectToHostEncrypted(address, port.value(), QStringLiteral("course-messenger.local"));
        });
        connect(&disconnectButton, &QPushButton::clicked, this, [this] {
            listener.close();
            if (socket)
                closeSocket(socket);
            updateControls();
        });
        connect(&sendButton, &QPushButton::clicked, this, [this] { send(); });
        connect(&message, &QLineEdit::returnPressed, this, [this] { send(); });
        updateControls();
    }

    ~Messenger() override
    {
        listener.close();
        finishPending();
        if (socket) {
            socket->disconnect(this);
            socket->abort();
            delete socket;
        }
    }

private:
    static QString dialogKey(const QString &id, const QString &field)
    {
        return id == "default" ? "connection/" + field : "dialogs/" + id + '/' + field;
    }

    void addDialogItem(const QString &id, const QString &name)
    {
        auto *item = new QListWidgetItem(name, &dialogList);
        item->setData(Qt::UserRole, id);
        QSettings settings(settingsPath, QSettings::IniFormat);
        item->setData(ChatStyle::PreviewRole, settings.value(dialogKey(id, "preview"),
            QStringLiteral("Нет сообщений")));
    }

    void openDialog(const QListWidgetItem &item)
    {
        currentDialog = item.data(Qt::UserRole).toString();
        QSettings settings(settingsPath, QSettings::IniFormat);
        settings.setValue("dialogs/selected", currentDialog);
        host.setText(settings.value(dialogKey(currentDialog, "host"), "127.0.0.1").toString());
        port.setValue(settings.value(dialogKey(currentDialog, "port"), 42424).toInt());
        const QString filename = currentDialog == "default" ? "history.bin"
            : "dialogs/" + currentDialog + ".bin";
        archive = ChatHistory(QDir(dataRoot).filePath(filename));
        chatTitle.setText(item.text());
        history.clear();
        message.clear();
        if (!archive.load([this](const QString &entry) { addLine(entry); }))
            addLine(QStringLiteral("Не удалось полностью прочитать локальную историю."));
    }

    void createDialog()
    {
        bool accepted = false;
        const QString name = QInputDialog::getText(this, QStringLiteral("Новый диалог"),
            QStringLiteral("Имя собеседника"), QLineEdit::Normal, {}, &accepted).trimmed();
        if (!accepted || name.isEmpty())
            return;
        const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        QSettings settings(settingsPath, QSettings::IniFormat);
        auto ids = settings.value("dialogs/ids").toStringList();
        ids.append(id);
        settings.setValue("dialogs/ids", ids);
        settings.setValue(dialogKey(id, "name"), name.left(80));
        dialogFilter.clear();
        addDialogItem(id, name.left(80));
        dialogList.setCurrentRow(dialogList.count() - 1);
        host.setFocus();
        host.selectAll();
    }

    bool verifyDialogPeer(QSslSocket *peer)
    {
        if (!persistent)
            return true;
        const QString digest = QString::fromLatin1(peer->peerCertificate()
            .digest(QCryptographicHash::Sha256).toHex());
        if (digest.isEmpty())
            return false;
        QSettings settings(settingsPath, QSettings::IniFormat);
        const QString key = dialogKey(currentDialog, "peerSha256");
        const QString expected = settings.value(key).toString();
        if (!expected.isEmpty())
            return expected == digest;
        settings.setValue(key, digest);
        settings.sync();
        return settings.status() == QSettings::NoError;
    }

    void searchHistory()
    {
        QDialog dialog(this);
        dialog.setWindowTitle(QStringLiteral("Поиск по истории"));
        dialog.resize(580, 390);
        auto *layout = new QVBoxLayout(&dialog);
        auto *query = new QLineEdit(&dialog);
        auto *find = new QPushButton(QStringLiteral("Найти"), &dialog);
        auto *results = new QPlainTextEdit(&dialog);
        query->setPlaceholderText(QStringLiteral("Введите текст сообщения"));
        results->setReadOnly(true);
        results->document()->setMaximumBlockCount(1000);
        layout->addWidget(query);
        layout->addWidget(find);
        layout->addWidget(results);
        const auto search = [this, query, results] {
            const QString term = query->text().trimmed();
            results->clear();
            if (term.isEmpty())
                return;
            const bool complete = archive.load([&](const QString &entry) {
                if (entry.contains(term, Qt::CaseInsensitive))
                    results->appendPlainText(entry);
            });
            if (results->document()->isEmpty())
                results->appendPlainText(QStringLiteral("Совпадений нет."));
            if (!complete)
                results->appendPlainText(QStringLiteral("Часть истории не удалось прочитать."));
        };
        connect(find, &QPushButton::clicked, &dialog, search);
        connect(query, &QLineEdit::returnPressed, &dialog, search);
        query->setFocus();
        dialog.exec();
    }

    void configureIdentity()
    {
        QSettings settings(settingsPath, QSettings::IniFormat);
        QString paths[3];
        const QString keys[] = {"identity/ca", "identity/cert", "identity/key"};
        const QString labels[] = {QStringLiteral("Выберите сертификат центра (ca.pem)"),
            QStringLiteral("Выберите сертификат этого компьютера"),
            QStringLiteral("Выберите закрытый ключ этого компьютера")};
        for (int i = 0; i < 3; ++i) {
            paths[i] = QFileDialog::getOpenFileName(this, labels[i], settings.value(keys[i]).toString());
            if (paths[i].isEmpty())
                return;
        }
        const auto updated = readIdentity(paths[0], paths[1], paths[2]);
        if (updated.isNull()) {
            QMessageBox::warning(this, QStringLiteral("Сертификаты"),
                QStringLiteral("Не удалось прочитать сертификаты или закрытый RSA-ключ."));
            return;
        }
        for (int i = 0; i < 3; ++i)
            settings.setValue(keys[i], paths[i]);
        tls = updated;
        updateControls();
    }

    void rememberConnection()
    {
        if (!persistent)
            return;
        QSettings settings(settingsPath, QSettings::IniFormat);
        settings.setValue(dialogKey(currentDialog, "host"), host.text().trimmed());
        settings.setValue(dialogKey(currentDialog, "port"), port.value());
    }

    void record(const QString &line)
    {
        const QString entry = QDateTime::currentDateTime().toString("dd.MM.yyyy HH:mm:ss")
            + QStringLiteral("  ") + line;
        addLine(entry);
        if (!persistent)
            return;
        if (!archive.append(entry)) {
            addLine(QStringLiteral("Сообщение отображено, но не записано в историю."));
            return;
        }
        const QString preview = line.simplified().left(100);
        if (auto *item = dialogList.currentItem())
            item->setData(ChatStyle::PreviewRole, preview);
        QSettings settings(settingsPath, QSettings::IniFormat);
        settings.setValue(dialogKey(currentDialog, "preview"), preview);
    }

    void attach(QSslSocket *peer)
    {
        socket = peer;
        peer->setSslConfiguration(tls);
        peer->setReadBufferSize(MaxFrameBytes);
        QTimer::singleShot(15000, peer, [this, peer] {
            if (socket == peer && !peer->isEncrypted()) {
                addLine(QStringLiteral("Время ожидания защищённого соединения истекло."));
                closeSocket(peer);
            }
        });
        connect(peer, &QSslSocket::encrypted, this, [this, peer] {
            if (!verifyDialogPeer(peer)) {
                addLine(QStringLiteral("Сертификат собеседника не соответствует выбранному диалогу."));
                closeSocket(peer);
                return;
            }
            authorized = true;
            addLine(QStringLiteral("Защищённое соединение установлено."));
            updateControls();
        });
        connect(peer, &QSslSocket::readyRead, this, [this, peer] {
            if (!authorized)
                return;
            while (peer->canReadLine()) {
                const QByteArray line = peer->readLine(MaxFrameBytes + 1);
                if (!receive(peer, line)) {
                    addLine(QStringLiteral("Получен неверный пакет. Соединение закрыто."));
                    closeSocket(peer);
                    return;
                }
            }
            if (peer->bytesAvailable() >= MaxFrameBytes) {
                addLine(QStringLiteral("Получен слишком длинный пакет."));
                closeSocket(peer);
            }
        });
        connect(peer, &QSslSocket::errorOccurred, this, [this, peer](QAbstractSocket::SocketError error) {
            if (error != QAbstractSocket::RemoteHostClosedError) {
                addLine(QStringLiteral("Ошибка соединения. ") + peer->errorString());
                closeSocket(peer);
            }
        });
        connect(peer, &QSslSocket::disconnected, this, [this, peer] {
            addLine(QStringLiteral("Соединение закрыто."));
            closeSocket(peer);
        });
        updateControls();
    }

    void closeSocket(QSslSocket *peer)
    {
        if (socket != peer)
            return;
        socket = nullptr;
        authorized = false;
        finishPending();
        peer->disconnect(this);
        peer->abort();
        peer->deleteLater();
        updateControls();
    }

    bool receive(QSslSocket *peer, const QByteArray &line)
    {
        const auto frame = ChatProtocol::decode(line);
        if (frame.type == ChatProtocol::FrameType::Acknowledgement) {
            finishMessage(frame.id, true);
            return true;
        }
        if (frame.type != ChatProtocol::FrameType::Message
            || peer->bytesToWrite() + peer->encryptedBytesToWrite() > 65536)
            return false;
        record(QStringLiteral("Собеседник: ") + frame.text);
        const QByteArray acknowledgement = ChatProtocol::encodeAcknowledgement(frame.id);
        return peer->write(acknowledgement) == acknowledgement.size();
    }

    void finishMessage(const QByteArray &id, bool delivered)
    {
        const QString outgoing = pending.take(id);
        if (outgoing.isEmpty())
            return;
        const QString result = delivered ? QStringLiteral("  [Доставлено]")
                                         : QStringLiteral("  [Доставка не подтверждена]");
        record(QStringLiteral("Вы: ") + outgoing + result);
        updateDeliveryStatus();
    }

    void finishPending()
    {
        const auto ids = pending.keys();
        for (const auto &id : ids)
            finishMessage(id, false);
    }

    void updateDeliveryStatus()
    {
        deliveryStatus.setText(pending.isEmpty() ? QString() :
            QStringLiteral("Ожидают подтверждения: %1").arg(pending.size()));
    }

    void send()
    {
        if (!socket || !authorized)
            return;
        const QString input = message.text();
        const QByteArray payload = input.toUtf8();
        if (input.trimmed().isEmpty())
            return;
        if (payload.size() > MaxMessageBytes || payload.contains('\n') || payload.contains('\r')) {
            addLine(QStringLiteral("Введите одну строку длиной до 4096 байт."));
            return;
        }
        if (pending.size() >= MaxPendingMessages ||
            socket->bytesToWrite() + socket->encryptedBytesToWrite() > 65536) {
            addLine(QStringLiteral("Очередь отправки заполнена. Повторите попытку позже."));
            return;
        }
        const QByteArray id = QUuid::createUuid().toByteArray(QUuid::WithoutBraces);
        const QByteArray frame = ChatProtocol::encodeMessage(id, payload);
        if (socket->write(frame) == frame.size()) {
            pending.insert(id, input);
            updateDeliveryStatus();
            QTimer::singleShot(15000, this, [this, id] { finishMessage(id, false); });
            message.clear();
        } else {
            addLine(QStringLiteral("Не удалось поставить сообщение в очередь отправки."));
        }
    }

    void updateControls()
    {
        const bool idle = !socket && !listener.isListening();
        const bool encrypted = authorized;
        dialogList.setEnabled(idle && persistent);
        newDialog.setEnabled(idle && persistent);
        listenButton.setEnabled(idle && !tls.isNull());
        connectButton.setEnabled(idle && !tls.isNull());
        settingsButton.setEnabled(idle);
        searchButton.setEnabled(persistent);
        if (tls.isNull())
            status.setText(QStringLiteral("Выберите сертификаты для первого подключения."));
        else if (encrypted)
            status.setText(QStringLiteral("Защищённое соединение установлено"));
        else if (socket)
            status.setText(QStringLiteral("Установка соединения…"));
        else if (listener.isListening())
            status.setText(QStringLiteral("Ожидание собеседника"));
        else
            status.setText(QStringLiteral("Нет подключения"));
        disconnectButton.setEnabled(!idle);
        host.setEnabled(idle);
        port.setEnabled(idle);
        message.setEnabled(encrypted);
        sendButton.setEnabled(encrypted);
    }

    void addLine(const QString &text)
    {
        auto cursor = history.textCursor();
        cursor.movePosition(QTextCursor::End);
        QTextBlockFormat block;
        QTextCharFormat style;
        const bool outgoing = text.mid(21).startsWith(QStringLiteral("Вы: "));
        const bool incoming = text.mid(21).startsWith(QStringLiteral("Собеседник: "));
        block.setAlignment(outgoing ? Qt::AlignRight : Qt::AlignLeft);
        block.setTopMargin(5);
        block.setBottomMargin(5);
        if (outgoing) {
            style.setBackground(QColor("#67469e"));
            style.setForeground(Qt::white);
        } else if (incoming) {
            style.setBackground(QColor("#fcfaff"));
            style.setForeground(QColor("#30283e"));
        } else {
            style.setForeground(QColor("#514666"));
        }
        if (!history.document()->isEmpty())
            cursor.insertBlock(block);
        else
            cursor.setBlockFormat(block);
        cursor.insertText(text, style);
        history.setTextCursor(cursor);
        history.ensureCursorVisible();
    }

    QSslConfiguration tls;
    ChatHistory archive;
    QString dataRoot;
    QString currentDialog = QStringLiteral("default");
    QListWidget dialogList;
    QLineEdit dialogFilter;
    QLabel emptyChat{QStringLiteral("В этом чате пока нет сообщений")};
    QPushButton newDialog{QStringLiteral("Новый диалог")};
    QLabel chatTitle;
    bool authorized = false;
    QString settingsPath;
    bool persistent;
    QLabel status;
    QLabel deliveryStatus;
    QPushButton searchButton{QStringLiteral("Поиск…")};
    QHash<QByteArray, QString> pending;
    QPushButton settingsButton{QStringLiteral("Сертификаты…")};
    Listener listener;
    QSslSocket *socket = nullptr;
    QLineEdit host;
    QSpinBox port;
    QPushButton listenButton{QStringLiteral("Ожидать подключение")};
    QPushButton connectButton{QStringLiteral("Подключиться")};
    QPushButton disconnectButton{QStringLiteral("Отключиться")};
    QTextEdit history;
    QLineEdit message;
    QPushButton sendButton{QStringLiteral("Отправить")};
};
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    const bool opensslAvailable = QSslSocket::setActiveBackend(QStringLiteral("openssl"));
    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Мессенджер с взаимной проверкой сертификатов TLS"));
    parser.addHelpOption();
    const QCommandLineOption ca(QStringLiteral("ca"), QStringLiteral("Сертификат доверенного центра"), QStringLiteral("файл"));
    const QCommandLineOption cert(QStringLiteral("cert"), QStringLiteral("Сертификат этого компьютера"), QStringLiteral("файл"));
    const QCommandLineOption key(QStringLiteral("key"), QStringLiteral("Закрытый ключ этого компьютера"), QStringLiteral("файл"));
    const QCommandLineOption profile(QStringLiteral("profile"),
        QStringLiteral("Каталог данных для отдельного экземпляра"), QStringLiteral("каталог"));
    parser.addOptions({ca, cert, key, profile});
    parser.process(app);

    if (!opensslAvailable || !QSslSocket::supportsSsl()) {
        QMessageBox::critical(nullptr, QStringLiteral("Ошибка запуска"),
            QStringLiteral("Qt не смог загрузить TLS-бэкенд OpenSSL."));
        return 1;
    }

    app.setOrganizationName(QStringLiteral("CourseMessenger"));
    app.setApplicationName(QStringLiteral("CourseMessenger"));
    const QString dataDirectory = parser.isSet(profile) ? parser.value(profile)
        : QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (dataDirectory.isEmpty() || !QDir().mkpath(dataDirectory)) {
        QMessageBox::critical(nullptr, QStringLiteral("Ошибка запуска"),
            QStringLiteral("Не удалось создать каталог данных."));
        return 1;
    }
    QLockFile lock(QDir(dataDirectory).filePath("chat.lock"));
    if (!lock.tryLock()) {
        QMessageBox::critical(nullptr, QStringLiteral("Ошибка запуска"),
            QStringLiteral("Этот профиль уже открыт или каталог данных недоступен."));
        return 1;
    }

    QSettings settings(QDir(dataDirectory).filePath("settings.ini"), QSettings::IniFormat);
    const bool cliIdentity = parser.isSet(ca) || parser.isSet(cert) || parser.isSet(key);
    const auto tls = cliIdentity ? readIdentity(parser.value(ca), parser.value(cert), parser.value(key))
        : readIdentity(settings.value("identity/ca").toString(), settings.value("identity/cert").toString(),
            settings.value("identity/key").toString());
    if (cliIdentity && tls.isNull()) {
        QMessageBox::critical(nullptr, QStringLiteral("Ошибка запуска"),
            QStringLiteral("Проверьте пути к сертификатам и закрытому ключу."));
        return 1;
    }

    Messenger messenger(tls, dataDirectory);
    messenger.show();
    return app.exec();
}
