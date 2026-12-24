#include "e2ee.h"
#include "linea_style.h"
#include "reply_text.h"
#include "session_store.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QButtonGroup>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QElapsedTimer>
#include <QStandardPaths>
#include <QFormLayout>
#include <QDialog>
#include <QFile>
#include <QFileDialog>
#include <QLockFile>
#include <QMenu>
#include <QSaveFile>
#include <QTemporaryDir>
#include <QPainter>
#include <QHBoxLayout>
#include <QHash>
#include <QKeyEvent>
#include <QKeySequence>
#include <QInputDialog>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSet>
#include <QSettings>
#include <QShortcut>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QStackedWidget>
#include <QTimer>
#include <QUrlQuery>
#include <QUuid>
#include <QVBoxLayout>

#include <functional>
#include <memory>
#include <utility>

namespace {
class SessionCookies final : public QNetworkCookieJar {
public:
    using QNetworkCookieJar::QNetworkCookieJar;
    void clear() { setAllCookies({}); }
};

QUrl serverUrl(const QString &value)
{
    QUrl url(value.trimmed(), QUrl::StrictMode);
    const auto authority = url.authority(QUrl::FullyEncoded);
    if (!url.isValid() || url.scheme() != "https" || url.host().isEmpty()
        || authority.contains('@') || authority.endsWith(':') || url.port() == 0
        || url.hasQuery() || url.hasFragment() || (!url.path().isEmpty() && url.path() != "/"))
        return {};
    url.setPath({});
    return url;
}

QSslCertificate builtInLocalAuthority(const QUrl &origin)
{
    if (origin.scheme() != "https" || origin.port() != 8787)
        return QSslCertificate();
    const QHostAddress address(origin.host());
    const bool local = origin.host() == "localhost" || address.isLoopback() ||
        (!address.isNull() && QNetworkInterface::allAddresses().contains(address));
    if (!local)
        return QSslCertificate();
    QFile pem(":/linea/local-ca.pem");
    if (!pem.open(QIODevice::ReadOnly))
        return QSslCertificate();
    const auto certificates = QSslCertificate::fromData(pem.readAll(), QSsl::Pem);
    return certificates.size() == 1 ? certificates.first() : QSslCertificate();
}
}

class Linea final : public QWidget {
public:
    Linea()
    {
        setWindowTitle("Переклик");
        resize(1130, 710);
        setObjectName("linea");
        setMinimumSize(720, 425);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->addWidget(&screens);
        auto *login = new QWidget;
        auto *loginPage = new QVBoxLayout(login);
        auto *loginCard = new QWidget(login);
        loginCard->setObjectName("card");
        loginCard->setMaximumWidth(420);
        loginPage->addStretch();
        loginPage->addWidget(loginCard, 0, Qt::AlignHCenter);
        loginPage->addStretch(2);
        loginCard->setMinimumWidth(365);
        auto *form = new QVBoxLayout(loginCard);
        form->setContentsMargins(30, 27, 30, 27);
        form->setSpacing(10);
        auto *mark = new QLabel("П");
        mark->setObjectName("brandMark");
        mark->setAlignment(Qt::AlignCenter);
        mark->setFixedSize(42, 42);
        form->addWidget(mark, 0, Qt::AlignLeft);
        auto *brand = new QLabel("Переклик");
        brand->setObjectName("loginHeading");
        form->addWidget(brand);
        auto *tabs = new QWidget;
        tabs->setObjectName("authTabs");
        auto *tabLayout = new QHBoxLayout(tabs);
        tabLayout->setContentsMargins(4, 4, 4, 4);
        auto *signIn = new QPushButton("Вход");
        auto *signUp = new QPushButton("Регистрация");
        auto *modes = new QButtonGroup(tabs);
        for (auto *button : {signIn, signUp}) {
            button->setCheckable(true);
            modes->addButton(button);
            tabLayout->addWidget(button, 1);
        }
        signIn->setChecked(true);
        form->addWidget(tabs);
        connect(signIn, &QPushButton::clicked, this, [this] {
            registering = false;
            submit.setText("Войти");
        });
        connect(signUp, &QPushButton::clicked, this, [this] {
            registering = true;
            submit.setText("Создать аккаунт");
        });

        network.setCookieJar(cookies);
        auto savedAddress = settings.value("server", "https://127.0.0.1:8787").toString();
        if (savedAddress.startsWith("http://"))
            savedAddress.replace(0, 7, "https://");
        address.setText(savedAddress);
        password.setEchoMode(QLineEdit::Password);
        form->addWidget(new QLabel("Имя"));
        form->addWidget(&name);
        form->addWidget(new QLabel("Пароль"));
        form->addWidget(&password);
        auto *options = new QHBoxLayout;
        options->addWidget(&showPassword);
        options->addWidget(&rememberLogin);
        form->addLayout(options);
        rememberLogin.setChecked(settings.value("rememberLogin", false).toBool());
        connect(&showPassword, &QCheckBox::toggled, this, [this](bool visible) {
            password.setEchoMode(visible ? QLineEdit::Normal : QLineEdit::Password);
        });
        form->addWidget(&submit);
        auto *connectOptions = new QPushButton("Настройки подключения");
        form->addWidget(connectOptions);
        form->addWidget(&loginStatus);
        auto *connectionDialog = new QDialog(this);
        connectionDialog->setWindowTitle("Подключение");
        auto *connectionForm = new QFormLayout(connectionDialog);
        connectionForm->addRow("Сервер", &address);
        auto *trustButtons = new QHBoxLayout;
        auto *chooseCa = new QPushButton("Выбрать сертификат CA…");
        auto *resetCa = new QPushButton("По умолчанию");
        trustButtons->addWidget(chooseCa);
        trustButtons->addWidget(resetCa);
        connectionForm->addRow(trustButtons);
        trustStatus.setWordWrap(true);
        trustStatus.setTextFormat(Qt::PlainText);
        loginStatus.setWordWrap(true);
        loginStatus.setTextFormat(Qt::PlainText);
        status.setTextFormat(Qt::PlainText);
        connectionForm->addRow(&trustStatus);
        auto *connectionDone = new QPushButton("Готово");
        connectionForm->addRow(connectionDone);
        connect(connectionDone, &QPushButton::clicked, connectionDialog, &QDialog::accept);
        connect(connectOptions, &QPushButton::clicked, connectionDialog, &QDialog::open);
        loadSavedTrust();
        connect(&address, &QLineEdit::textChanged, this, [this] { loadSavedTrust(); });
        connect(chooseCa, &QPushButton::clicked, this, [this] { chooseAuthority(); });
        connect(resetCa, &QPushButton::clicked, this, [this] {
            const auto local = builtInLocalAuthority(serverUrl(address.text()));
            setAuthority(local, !local.isNull());
        });
        screens.addWidget(login);
        connect(&submit, &QPushButton::clicked, this, [this] { authenticate(); });
        connect(&password, &QLineEdit::returnPressed, &submit, &QPushButton::click);

        auto *workspace = new QWidget;
        auto *shell = new QHBoxLayout(workspace);
        shell->setContentsMargins(18, 18, 18, 18);
        shell->setSpacing(1);
        auto *sidebarCard = new QWidget;
        sidebarCard->setObjectName("sidebar");
        sidebarCard->setMinimumWidth(296);
        sidebarCard->setMaximumWidth(352);
        auto *sidebar = new QVBoxLayout(sidebarCard);
        sidebar->setContentsMargins(10, 14, 10, 10);
        sidebar->setSpacing(9);
        auto *brandRow = new QHBoxLayout;
        brandRow->setContentsMargins(5, 0, 5, 2);
        auto *logo = new QLabel("П");
        logo->setObjectName("brandMark");
        logo->setFixedSize(42, 42);
        logo->setAlignment(Qt::AlignCenter);
        brandRow->addWidget(logo);
        auto *brandText = new QVBoxLayout;
        brandText->setSpacing(0);
        auto *workspaceBrand = new QLabel("Переклик");
        workspaceBrand->setObjectName("workspaceBrand");
        account.setObjectName("muted");
        account.setAccessibleName("Имя аккаунта");
        brandText->addWidget(workspaceBrand);
        brandText->addWidget(&account);
        brandRow->addLayout(brandText, 1);
        setIconButton(newChat, "Новый чат");
        brandRow->addWidget(&newChat);
        sidebar->addLayout(brandRow);

        auto *tools = new QHBoxLayout;
        tools->setContentsMargins(2, 0, 4, 0);
        setIconButton(sidebarMenu, "Меню");
        auto *menu = new QMenu(&sidebarMenu);
        auto *openSettings = menu->addAction("Настройки");
        auto *showQueue = menu->addAction("В очереди");
        menu->addSeparator();
        auto *logout = menu->addAction("Выйти");
        sidebarMenu.setMenu(menu);
        tools->addWidget(&sidebarMenu);
        filter.setObjectName("dialogSearch");
        filter.setPlaceholderText("Поиск по диалогам");
        filter.setClearButtonEnabled(true);
        searchIndicator = filter.addAction(QIcon(), QLineEdit::LeadingPosition);
        tools->addWidget(&filter, 1);
        sidebar->addLayout(tools);

        auto *sections = new QButtonGroup(sidebarCard);
        auto *tabsRow = new QHBoxLayout;
        tabsRow->setContentsMargins(0, 0, 0, 0);
        tabsRow->setSpacing(5);
        const QList<QPair<Section, QPushButton *>> sectionButtons{
            {Section::Chats, &allChats}, {Section::Unread, &unreadChats},
            {Section::Contacts, &savedContacts}, {Section::Archive, &archiveChats}
        };
        for (const auto &[section, button] : sectionButtons) {
            button->setObjectName("section");
            button->setCheckable(true);
            button->setCursor(Qt::PointingHandCursor);
            tabsRow->addWidget(button, 1);
            sections->addButton(button, int(section));
        }
        allChats.setChecked(true);
        auto *folderBar = new QWidget;
        folderBar->setObjectName("folderBar");
        folderBar->setLayout(tabsRow);
        sidebar->addWidget(folderBar);
        directory.setObjectName("dialogs");
        directory.setMouseTracking(true);
        directory.setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        directory.setItemDelegate(new LineaStyle::DialogRows(&directory, canvas.colors));
        sidebar->addWidget(&directory, 1);
        emptyDirectory.setObjectName("muted");
        emptyDirectory.setWordWrap(true);
        emptyDirectory.setAlignment(Qt::AlignCenter);
        sidebar->addWidget(&emptyDirectory, 1);
        connect(&filter, &QLineEdit::textChanged, this, [this] { filterDialogs(); });
        connect(sections, &QButtonGroup::idClicked, this, [this](int id) {
            section = Section(id);
            filterDialogs();
        });
        connect(showQueue, &QAction::triggered, this, [this, sections] {
            sections->setExclusive(false);
            if (auto *button = sections->checkedButton()) button->setChecked(false);
            sections->setExclusive(true);
            section = Section::Queue;
            filterDialogs();
        });
        auto *findShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_K), workspace);
        connect(findShortcut, &QShortcut::activated, &filter, [this] { filter.setFocus(); });
        shell->addWidget(sidebarCard, 1);

        auto *chat = new QVBoxLayout(&canvas);
        chat->setContentsMargins(0, 0, 0, 12);
        chat->setSpacing(4);
        chatHeader.setObjectName("chatHeader");
        chatHeader.setMinimumHeight(61);
        auto *header = new QHBoxLayout(&chatHeader);
        header->setContentsMargins(16, 8, 14, 8);
        peerAvatar.setFixedSize(40, 40);
        header->addWidget(&peerAvatar);
        auto *identity = new QVBoxLayout;
        identity->setSpacing(1);
        title.setObjectName("chatTitle");
        title.setTextFormat(Qt::PlainText);
        identity->addWidget(&title);
        auto *kind = new QLabel("Личный чат");
        kind->setObjectName("muted");
        identity->addWidget(kind);
        header->addLayout(identity, 1);
        setIconButton(searchChat, "Поиск по чату");
        setIconButton(dialogActions, "Действия с диалогом");
        header->addWidget(&searchChat);
        header->addWidget(&dialogActions);
        connect(&dialogActions, &QPushButton::clicked, this, [this] {
            openDialogMenu(peer, dialogActions.mapToGlobal(dialogActions.rect().bottomLeft()));
        });
        chat->addWidget(&chatHeader);
        searchChat.setCheckable(true);
        searchChat.setEnabled(false);
        searchText.setPlaceholderText("Поиск по переписке");
        searchText.setClearButtonEnabled(true);
        searchText.hide();
        chat->addWidget(&searchText);
        searchStatus.setTextFormat(Qt::PlainText);
        searchStatus.hide();
        chat->addWidget(&searchStatus);
        connect(&searchChat, &QPushButton::toggled, this, [this](bool visible) {
            searchText.setVisible(visible);
            if (visible) searchText.setFocus();
            else searchText.clear();
        });
        connect(&searchText, &QLineEdit::textChanged, this, [this] {
            cancelEarlierSearch();
            filterMessages();
        });
        auto *chatSearchShortcut = new QShortcut(QKeySequence::Find, workspace);
        connect(chatSearchShortcut, &QShortcut::activated, this, [this] {
            if (!peer) return;
            searchChat.setChecked(true);
            searchText.setFocus();
            searchText.selectAll();
        });
        auto *pinBar = new QHBoxLayout;
        pinnedLabel.setTextFormat(Qt::PlainText);
        pinnedLabel.setWordWrap(true);
        pinBar->addWidget(&pinnedLabel, 1);
        pinBar->addWidget(&unpinButton);
        chat->addLayout(pinBar);
        connect(&unpinButton, &QPushButton::clicked, this, [this] {
            changeMessagePin(pinnedMessage["id"].toInteger(), false);
        });
        chat->addWidget(&peerStatus);
        auto *keyActions = new QHBoxLayout;
        keyActions->addWidget(&recoverKey);
        keyActions->addWidget(&importKeyButton);
        keyActions->addStretch();
        chat->addLayout(keyActions);
        connect(&recoverKey, &QPushButton::clicked, this, [this] { openKeySettings(); });
        connect(&importKeyButton, &QPushButton::clicked, this, [this] { importKey(); });
        connect(&verifyButton, &QPushButton::clicked, this, [this] { verifyPeerKey(); });
        auto *historyActions = new QHBoxLayout;
        historyActions->addWidget(&older);
        historyActions->addWidget(&recent);
        chat->addLayout(historyActions);
        stream.setObjectName("thread");
        stream.setWordWrap(true);
        stream.setResizeMode(QListView::Adjust);
        stream.setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
        stream.setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        stream.setItemDelegate(new LineaStyle::MessageRows(&stream, canvas.colors));
        chat->addWidget(&stream, 1);
        auto *selectionBar = new QHBoxLayout;
        selectionBar->addWidget(&copySelection);
        selectionBar->addWidget(&finishSelection);
        selectionBar->addStretch();
        chat->addLayout(selectionBar);
        connect(&copySelection, &QPushButton::clicked, this, [this] {
            QStringList texts;
            for (int i = 0; i < stream.count(); ++i) {
                const auto *item = stream.item(i);
                const auto text = item->data(Qt::UserRole + 3).toString();
                if (item->isSelected() && !item->isHidden() && !text.isEmpty()) texts.append(text);
            }
            if (!texts.isEmpty()) QApplication::clipboard()->setText(texts.join("\n\n"));
            setSelecting(false);
        });
        connect(&finishSelection, &QPushButton::clicked, this, [this] { setSelecting(false); });
        setSelecting(false);
        emptyChat.setAlignment(Qt::AlignCenter);
        emptyChat.setObjectName("emptyChat");
        chat->addWidget(&emptyChat, 1, Qt::AlignCenter);
        connect(&older, &QPushButton::clicked, this, [this] {
            if (thread.isEmpty()) return;
            const auto cursor = thread.first().toObject()["id"].toInteger();
            const auto query = searchText.text().trimmed();
            if (!cursor) return;
            if (!query.isEmpty()) {
                searchingEarlier = true;
                filterMessages();
                findEarlier(cursor, query, ++searchRun, generation);
                return;
            }
            hasEarlier = false;
            before = cursor;
            ++generation;
            filterMessages();
            poll();
        });
        connect(&recent, &QPushButton::clicked, this, [this] {
            cancelEarlierSearch();
            hasEarlier = false;
            before = 0;
            ++generation;
            filterMessages();
            poll();
        });
        auto *actions = new QHBoxLayout;
        replyBar.setObjectName("replyBar");
        auto *composeBar = new QHBoxLayout(&replyBar);
        composeBar->setContentsMargins(11, 5, 6, 5);
        auto *replyLabels = new QVBoxLayout;
        replyLabels->setSpacing(1);
        composeAuthor.setObjectName("replyAuthor");
        composeAuthor.setTextFormat(Qt::PlainText);
        composeLabel.setTextFormat(Qt::PlainText);
        composeLabel.setWordWrap(true);
        replyLabels->addWidget(&composeAuthor);
        replyLabels->addWidget(&composeLabel);
        composeBar->addLayout(replyLabels, 1);
        composeBar->addWidget(&cancelCompose);
        replyBar.setMaximumWidth(720);
        auto *replyPosition = new QHBoxLayout;
        replyPosition->setContentsMargins(12, 0, 12, 0);
        replyPosition->addStretch(1);
        replyPosition->addWidget(&replyBar, 100);
        replyPosition->addStretch(1);
        chat->addLayout(replyPosition);
        connect(&cancelCompose, &QPushButton::clicked, this, [this] { setComposeContext({}, {}); });
        setComposeContext({}, {});
        actions->setContentsMargins(12, 4, 12, 0);
        auto *composer = new QWidget;
        composer->setObjectName("composer");
        auto *composeField = new QHBoxLayout(composer);
        composeField->setContentsMargins(4, 3, 8, 3);
        composeField->setSpacing(2);
        setIconButton(emojiButton, "Эмодзи");
        message.setObjectName("messageInput");
        message.setTabChangesFocus(true);
        message.installEventFilter(this);
        connect(&message, &QPlainTextEdit::blockCountChanged, this, [this] { updateMessageHeight(); });
        composeField->addWidget(&emojiButton);
        composeField->addWidget(&message, 1);
        composerBar.setObjectName("composerBar");
        actions->addWidget(composer, 1);
        setIconButton(sendButton, "Отправить");
        sendButton.setObjectName("sendRound");
        sendButton.setFixedSize(48, 48);
        actions->addWidget(&sendButton);
        composerBar.setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        composerBar.setMaximumWidth(744);
        composerBar.setLayout(actions);
        auto *emojiMenu = new QMenu(&emojiButton);
        for (const QString &emoji : {QString("🙂"), QString("😂"), QString("❤️"), QString("👍"), QString("🎉")})
            emojiMenu->addAction(emoji, this, [this, emoji] { message.insertPlainText(emoji); message.setFocus(); });
        emojiButton.setMenu(emojiMenu);
        auto *composerPosition = new QHBoxLayout;
        composerPosition->addStretch(1);
        composerPosition->addWidget(&composerBar, 100);
        composerPosition->addStretch(1);
        chat->addLayout(composerPosition);
        auto *preferencesDialog = new QDialog(this);
        preferencesDialog->setWindowTitle("Настройки");
        auto *preferences = new QFormLayout(preferencesDialog);
        theme.addItems({"Как на устройстве", "Светлая", "Тёмная"});
        accent.addItems({"Сиреневый", "Бирюзовый", "Синий"});
        size.addItems({"Обычный", "Крупный", "Очень крупный"});
        preferences->addRow("Тема", &theme);
        preferences->addRow("Акцент", &accent);
        preferences->addRow("Размер сообщений", &size);
        preferences->addRow(&keyButton);
        connect(&keyButton, &QPushButton::clicked, this, [this] { openKeySettings(); });
        preferences->addRow(&verifyButton);
        auto *transfer = new QPushButton("Перенос ключа…");
        auto *transferMenu = new QMenu(transfer);
        transferMenu->addAction("Сохранить зашифрованную копию", this, [this] { exportKey(); });
        transferMenu->addAction("Импортировать зашифрованную копию", this, [this] { importKey(); });
        transfer->setMenu(transferMenu);
        preferences->addRow(transfer);
        auto *done = new QPushButton("Готово");
        preferences->addRow(done);
        connect(done, &QPushButton::clicked, preferencesDialog, &QDialog::accept);
        connect(openSettings, &QAction::triggered, preferencesDialog, &QDialog::open);
        chat->addWidget(&status);
        shell->addWidget(&canvas, 2);
        submit.setObjectName("primary");
        screens.addWidget(workspace);
        message.setPlaceholderText("Сообщение");
        theme.setCurrentIndex(settings.value("theme", 0).toInt());
        if (!settings.value("blueThemeDefault", false).toBool()) {
            if (settings.value("accent", 0).toInt() == 0) settings.setValue("accent", 2);
            settings.setValue("blueThemeDefault", true);
        }
        accent.setCurrentIndex(settings.value("accent", 2).toInt());
        size.setCurrentIndex(settings.value("size", 0).toInt());
        for (auto *control : {&theme, &accent, &size})
            connect(control, &QComboBox::currentIndexChanged, this, [this] { applyStyle(); });
        applyStyle();
        connect(logout, &QAction::triggered, this, [this] {
            request("/api/logout", QJsonObject{}, [this](const auto &, const QString &error) {
                if (!error.isEmpty()) { status.setText(error); return; }
                forgetSession(base.toEncoded());
                settings.setValue("rememberLogin", false);
                rememberLogin.setChecked(false);
                cookies->clear();
                deviceKey.lock();
                keyPublished = false;
                activatingKey = false;
                keyButton.setEnabled(true);
                pendingText.clear();
                pendingCipher.clear();
                pendingId.clear();
                waiting = QJsonArray{};
                keyButton.setText("Ключ шифрования");
                self = 0;
                readThrough.clear();
                allChats.setChecked(true);
                section = Section::Chats;
                filter.clear();
                ++generation;
                latest = QJsonArray{};
                thread = QJsonArray{};
                directory.clear();
                stream.clear();
                message.clear();
                chooseChat(0, {});
                filterDialogs();
                screens.setCurrentIndex(0);
            });
        });
        connect(&newChat, &QPushButton::clicked, this, [this] {
            bool accepted = false;
            const auto lookup = QInputDialog::getText(this, "Новый чат", "Точное @имя", QLineEdit::Normal, {}, &accepted);
            if (!accepted || lookup.trimmed().isEmpty()) return;
            request("/api/people/find", payload({{"name", lookup}}), [this](const auto &data, const QString &error) {
                if (!error.isEmpty()) { status.setText(error); return; }
                const auto contact = data.object();
                chooseChat(contact["id"].toInteger(), contact["name"].toString());
            });
        });
        connect(&directory, &QListWidget::itemClicked, this, [this](const QListWidgetItem *item) {
            chooseChat(item->data(Qt::UserRole).toLongLong(), item->data(Qt::UserRole + 1).toString());
        });
        directory.setContextMenuPolicy(Qt::CustomContextMenu);
        connect(&directory, &QListWidget::customContextMenuRequested, this, [this](const QPoint &point) {
            const auto *item = directory.itemAt(point);
            if (item)
                openDialogMenu(item->data(Qt::UserRole).toLongLong(), directory.viewport()->mapToGlobal(point));
        });
        connect(&sendButton, &QPushButton::clicked, this, [this] { send(); });
        stream.setContextMenuPolicy(Qt::CustomContextMenu);
        connect(&stream, &QListWidget::customContextMenuRequested, this, [this](const QPoint &point) {
            if (!selecting) openMessageMenu(stream.itemAt(point), stream.viewport()->mapToGlobal(point));
        });
        connect(&stream, &QListWidget::itemClicked, this, [this](QListWidgetItem *item) {
            if (!selecting && QApplication::mouseButtons() == Qt::NoButton)
                openMessageMenu(item, stream.viewport()->mapToGlobal(stream.visualItemRect(item).center()));
        });
        auto *messageMenuKey = new QShortcut(QKeySequence(Qt::Key_Return), &stream);
        messageMenuKey->setContext(Qt::WidgetShortcut);
        connect(messageMenuKey, &QShortcut::activated, this, [this] {
            const auto *item = stream.currentItem();
            if (item && !selecting)
                openMessageMenu(item, stream.viewport()->mapToGlobal(stream.visualItemRect(item).center()));
        });
        auto *copyText = new QShortcut(QKeySequence::Copy, &stream);
        copyText->setContext(Qt::WidgetShortcut);
        connect(copyText, &QShortcut::activated, this, [this] {
            const auto *item = stream.currentItem();
            if (!item) return;
            const auto excerpt = stream.selectedExcerpt(item);
            if (!excerpt.isEmpty()) QApplication::clipboard()->setText(excerpt);
        });
        connect(&timer, &QTimer::timeout, this, [this] { poll(); });
        timer.start(1500);
        chooseChat(0, {});
        filterDialogs();
        QTimer::singleShot(0, this, [this] { restoreLogin(); });
    }

private:
    enum class Section { Chats, Unread, Contacts, Archive, Queue };
    using Callback = std::function<void(const QJsonDocument &, const QString &)>;
    QSettings settings{"CourseMessenger", "Linea"};
    QNetworkAccessManager network;
    SessionCookies *const cookies = new SessionCookies(&network);
    QSslCertificate authorityCertificate;
    QSslConfiguration tls;
    QStackedWidget screens;
    LineaStyle::Canvas canvas;
    QWidget chatHeader, composerBar, replyBar;
    QLineEdit address, name, password, filter;
    QPlainTextEdit message;
    QCheckBox showPassword{"Показать пароль"};
    QCheckBox rememberLogin{"Запомнить вход"};
    bool registering = false;
    QPushButton submit{"Войти"}, sendButton{"Отправить"};
    QPushButton keyButton{"Ключ шифрования"}, verifyButton{"Сверить ключ собеседника"};
    QPushButton recoverKey{"Восстановить ключ…"}, importKeyButton{"Импортировать копию…"};
    QLabel peerStatus;
    EndToEndKey deviceKey;
    QString profile, peerName, peerKey;
    bool keyPublished = false, fetchingKey = false, sending = false, peerKeySaved = false, activatingKey = false;
    QElapsedTimer keyRefresh;
    QPushButton older{"Более ранние"}, recent{"К последним"};
    QPushButton allChats{"Все"}, unreadChats{"Новые"}, savedContacts{"Контакты"};
    QPushButton archiveChats{"Архив"}, newChat, sidebarMenu;
    QPushButton searchChat{"Поиск в чате"}, emojiButton{"Эмодзи"}, dialogActions{"···"};
    QLineEdit searchText;
    QLabel searchStatus;
    QString searchNotice;
    int searchRun = 0;
    bool searchingEarlier = false, hasEarlier = false;
    QLabel trustStatus, loginStatus, account, title{"Выбери диалог"}, status;
    QLabel emptyDirectory, emptyChat{"Выбери диалог или начни новый чат"}, peerAvatar;
    QAction *searchIndicator = nullptr;
    QLabel pinnedLabel, composeLabel, composeAuthor;
    QPushButton unpinButton{"Открепить"}, cancelCompose{"Отмена"};
    QPushButton copySelection{"Копировать выбранное"}, finishSelection{"Готово"};
    QListWidget directory;
    LineaStyle::MessageView stream;
    QComboBox theme, accent, size;
    QTimer timer;
    QUrl base;
    QJsonArray latest, thread, waiting;
    QJsonObject pinnedMessage;
    QHash<qint64, qint64> readThrough;
    Section section = Section::Chats;
    qint64 self = 0, peer = 0, before = 0;
    int generation = 0;
    bool fetchingDirectory = false, fetchingThread = false;
    bool refreshingOutbox = false, peerKeyMissing = false, pendingQueued = false;
    bool fetchingPin = false, selecting = false, forwarding = false;
    QString pendingText, pendingId, pendingCipher;
    QString composePrefix;
    qint64 pendingPeer = 0;

    static void setIconButton(QPushButton &button, const QString &name)
    {
        button.setObjectName("tool");
        button.setText({});
        button.setFixedSize(39, 39);
        button.setIconSize(QSize(22, 22));
        button.setAccessibleName(name);
        button.setToolTip(name);
        button.setCursor(Qt::PointingHandCursor);
    }

    void applyStyle()
    {
        settings.setValue("theme", theme.currentIndex());
        settings.setValue("accent", accent.currentIndex());
        settings.setValue("size", size.currentIndex());
        const bool dark = theme.currentIndex() == 2 ||
            (theme.currentIndex() == 0 && QApplication::palette().color(QPalette::Window).lightness() < 120);
        auto &colors = canvas.colors;
        colors.set(dark, accent.currentIndex(), size.currentIndex());
        const auto sheet = QString(
            "QWidget#linea{background:%1;} QWidget#card,QWidget#sidebar,QDialog{background:%2;border-radius:18px;}"
            "QWidget#sidebar{border-top-right-radius:0;border-bottom-right-radius:0;}"
            "QWidget#chatHeader{background:%2;border-bottom:1px solid %6;border-top-right-radius:18px;}"
            "QLabel,QCheckBox{color:%3;} QLabel#muted{color:%7;font-size:12px;}"
            "QLabel#workspaceBrand{font-size:20px;font-weight:750;} QLabel#chatTitle{font-size:17px;font-weight:700;}"
            "QLabel#brandMark{background:#193956;color:white;border-radius:13px;font-size:21px;font-weight:800;}"
            "QLabel#loginHeading{font-size:32px;font-weight:800;} QWidget#authTabs{background:%4;border-radius:13px;}"
            "QWidget#authTabs QPushButton:checked{background:%2;font-weight:650;}"
            "QPushButton,QComboBox,QLineEdit{background:%4;color:%3;padding:7px 10px;border:1px solid transparent;border-radius:11px;}"
            "QPushButton:hover{border-color:%6;} QPushButton#primary{background:%8;color:white;}"
            "QPushButton#primary:hover,QPushButton#sendRound:hover{background:%5;}"
            "QPushButton:disabled{color:%7;} QLineEdit{border-radius:18px;} QLineEdit:focus{border-color:%5;}"
            "QLineEdit#dialogSearch{min-height:22px;} QWidget#folderBar{border-bottom:1px solid %6;}"
            "QPushButton#section{background:transparent;color:%7;border:0;border-bottom:3px solid transparent;border-radius:0;padding:6px 3px;}"
            "QPushButton#section:hover,QPushButton#section:checked{color:%8;}"
            "QPushButton#section:checked{border-bottom-color:%5;font-weight:650;}"
            "QPushButton#tool{background:transparent;border:0;border-radius:18px;padding:0;}"
            "QPushButton#tool:hover,QPushButton#tool:checked{background:%4;} QPushButton#tool::menu-indicator{width:0px;}"
            "QPushButton#sendRound{background:%8;border:0;border-radius:24px;padding:0;}"
            "QPushButton#sendRound:disabled{background:%7;} QWidget#composer{background:%2;border:1px solid %6;border-radius:15px;}"
            "QPlainTextEdit#messageInput{background:transparent;border:0;padding:0 2px;font-size:%9px;}"
            "QWidget#replyBar{background:%2;border-left:3px solid %5;border-radius:8px;}"
            "QLabel#replyAuthor{color:%8;font-size:12px;font-weight:650;}"
            "QLabel#emptyChat{background:%2;border:1px solid %6;border-radius:17px;padding:18px 22px;font-size:16px;font-weight:600;}"
            "QListWidget#dialogs,QListWidget#thread{background:transparent;color:%3;border:0;outline:none;}"
            "QMenu{background:%2;color:%3;border:1px solid %6;border-radius:10px;padding:5px;}"
            "QMenu::item{padding:6px 14px;} QMenu::item:selected{background:%4;border-radius:6px;}")
            .arg(colors.page.name(), colors.surface.name(), colors.ink.name(), colors.soft.name(),
                 colors.accent.name(), colors.line.name(), colors.muted.name(), colors.active.name(),
                 QString::number(colors.messageSize));
        setStyleSheet(sheet);
        updateMessageHeight();
        newChat.setIcon(LineaStyle::icon(LineaStyle::Icon::NewChat, colors.active));
        sidebarMenu.setIcon(LineaStyle::icon(LineaStyle::Icon::Menu, colors.muted));
        searchChat.setIcon(LineaStyle::icon(LineaStyle::Icon::Find, colors.muted));
        searchIndicator->setIcon(searchChat.icon());
        dialogActions.setIcon(LineaStyle::icon(LineaStyle::Icon::More, colors.muted));
        emojiButton.setIcon(LineaStyle::icon(LineaStyle::Icon::Smile, colors.muted));
        sendButton.setIcon(LineaStyle::icon(LineaStyle::Icon::Send, QColor(Qt::white)));
        canvas.update();
        directory.viewport()->update();
        stream.doItemsLayout();
        stream.viewport()->update();
    }

    void updateMessageHeight()
    {
        const int lines = qMin(message.blockCount(), 5);
        const int margins = qRound(message.document()->documentMargin() * 2);
        message.setFixedHeight(lines * message.fontMetrics().lineSpacing() + margins + 2);
    }

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (watched != &message || event->type() != QEvent::KeyPress)
            return QWidget::eventFilter(watched, event);

        const auto *key = static_cast<QKeyEvent *>(event);
        if (key->key() != Qt::Key_Return && key->key() != Qt::Key_Enter)
            return QWidget::eventFilter(watched, event);

        const auto modifiers = key->modifiers() & ~Qt::KeypadModifier;
        if (modifiers == Qt::ShiftModifier) {
            if (!message.isReadOnly()) message.insertPlainText("\n");
        } else if (modifiers == Qt::NoModifier) {
            if (!key->isAutoRepeat()) send();
        } else {
            return QWidget::eventFilter(watched, event);
        }
        return true;
    }

    static QJsonObject payload(std::initializer_list<std::pair<QString, QJsonValue>> fields)
    {
        QJsonObject result;
        for (const auto &[key, value] : fields)
            result.insert(key, value);
        return result;
    }

    void setAuthority(const QSslCertificate &certificate, bool builtIn = false)
    {
        authorityCertificate = certificate;
        trustStatus.setText(certificate.isNull()
            ? "Доверие: системные сертификаты"
            : (builtIn ? QString("Сертификат этого Mac · SHA-256: ") : QString("CA SHA-256: "))
                + QString::fromLatin1(certificate.digest(QCryptographicHash::Sha256).toHex(':')));
    }

    void loadSavedTrust()
    {
        const auto origin = serverUrl(address.text());
        const auto saved = settings.value("caServer").toUrl();
        const auto local = builtInLocalAuthority(origin);
        QSslCertificate selected;
        if (!origin.isEmpty() && origin == saved)
            selected = QSslCertificate(settings.value("caCertificate").toByteArray(), QSsl::Pem);
        if (selected.isNull() || (!local.isNull() && selected == local))
            setAuthority(local, !local.isNull());
        else
            setAuthority(selected);
    }

    void chooseAuthority()
    {
        const auto path = QFileDialog::getOpenFileName(this, "Выбери публичный сертификат CA",
            {}, "Сертификат PEM (*.pem *.crt)");
        if (path.isEmpty()) return;
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || file.size() < 1 || file.size() > 65536) {
            loginStatus.setText("Не получилось прочитать сертификат CA.");
            return;
        }
        const auto certificates = QSslCertificate::fromData(file.read(65536), QSsl::Pem);
        if (certificates.size() != 1 || certificates.first().isNull()) {
            loginStatus.setText("Выбери файл с одним публичным сертификатом CA в формате PEM.");
            return;
        }
        setAuthority(certificates.first());
        loginStatus.clear();
    }

    void request(const QString &path, const QVariant &body, Callback callback)
    {
        QNetworkRequest req(base.resolved(QUrl(path)));
        req.setSslConfiguration(tls);
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        req.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
        req.setRawHeader("X-Local-Chat", "1");
        QNetworkReply *reply = nullptr;
        if (body.isValid()) {
            req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
            reply = network.post(req, QJsonDocument(body.value<QJsonObject>()).toJson(QJsonDocument::Compact));
        } else {
            reply = network.get(req);
        }
        auto *timeout = new QTimer(reply);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
        timeout->start(10000);
        connect(reply, &QNetworkReply::finished, this, [reply, callback = std::move(callback)] {
            const auto data = QJsonDocument::fromJson(reply->readAll());
            const auto code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            QString error;
            if (reply->error() == QNetworkReply::SslHandshakeFailedError)
                error = "Не удалось проверить TLS-соединение. Сверь адрес сервера и сертификат CA.";
            else if (code >= 300 && code < 400)
                error = "Сервер вернул переадресацию. Укажи его прямой HTTPS-адрес.";
            else if (reply->error() != QNetworkReply::NoError || code < 200 || code >= 300)
                error = data.object().value("error").toString(reply->errorString());
            else if (data.isNull())
                error = "Сервер вернул неверный ответ.";
            reply->deleteLater();
            callback(data, error);
        });
    }

    bool prepareConnection()
    {
        base = serverUrl(address.text());
        if (base.isEmpty()) {
            loginStatus.setText("Укажи прямой адрес сервера, например https://127.0.0.1:8787.");
            return false;
        }
        if (!QSslSocket::supportsSsl()) {
            loginStatus.setText("Эта сборка Qt не поддерживает TLS.");
            return false;
        }
        tls = QSslConfiguration::defaultConfiguration();
        tls.setProtocol(QSsl::TlsV1_2OrLater);
        tls.setPeerVerifyMode(QSslSocket::VerifyPeer);
        if (!authorityCertificate.isNull())
            tls.setCaCertificates({authorityCertificate});
        network.clearAccessCache();
        cookies->clear();
        return true;
    }

    void enterAccount(const QJsonObject &user)
    {
        self = user["id"].toInteger();
        const auto loginName = user["name"].toString();
        profile = QString::fromLatin1(QCryptographicHash::hash(
            base.toEncoded() + '\n' + QByteArray::number(self) + '\n' + loginName.toUtf8(),
            QCryptographicHash::Sha256).toHex());
        account.setText("@" + loginName);
        screens.setCurrentIndex(1);
        activateKey();
        poll();
    }

    void restoreLogin()
    {
        if (!rememberLogin.isChecked() || !prepareConnection()) return;
        const auto origin = base.toEncoded();
        const auto token = loadSession(origin);
        if (token.isEmpty()) return;
        QNetworkCookie cookie("__Host-linea_session", token);
        cookie.setPath("/");
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        if (!cookies->setCookiesFromUrl({cookie}, base.resolved(QUrl("/api/session")))) return;
        submit.setEnabled(false);
        request("/api/session", {}, [this, origin](const auto &data, const QString &error) {
            submit.setEnabled(true);
            if (error.isEmpty()) {
                enterAccount(data.object());
                return;
            }
            cookies->clear();
            loginStatus.setText("Не удалось восстановить вход. Войди заново.");
        });
    }

    void authenticate()
    {
        if (!submit.isEnabled() || !prepareConnection()) return;
        const auto selectedAuthority = authorityCertificate;
        const bool remember = rememberLogin.isChecked();
        submit.setEnabled(false);
        showPassword.setChecked(false);
        request(registering ? "/api/register" : "/api/login",
                payload({{"name", name.text()}, {"password", password.text()}}),
                [this, selectedAuthority, remember](const auto &data, const QString &error) {
            submit.setEnabled(true);
            loginStatus.setText(error);
            if (!error.isEmpty()) return;
            settings.setValue("server", base.toString());
            settings.setValue("caServer", base);
            settings.setValue("caCertificate", selectedAuthority.toPem());
            bool saved = false;
            if (remember) {
                for (const auto &cookie : cookies->cookiesForUrl(base.resolved(QUrl("/api/session")))) {
                    if (cookie.name() == "__Host-linea_session")
                        saved = saveSession(base.toEncoded(), cookie.value());
                }
            } else {
                forgetSession(base.toEncoded());
            }
            settings.setValue("rememberLogin", saved);
            password.clear();
            enterAccount(data.object());
            if (remember && !saved)
                status.setText("Не удалось запомнить вход в системном хранилище.");
        });
    }

    void chooseChat(qint64 id, const QString &who)
    {
        if (peer != id) {
            ++generation;
            cancelEarlierSearch();
            hasEarlier = false;
            before = 0;
            peerKey.clear();
            peerKeySaved = false;
            peerKeyMissing = false;
            keyRefresh.invalidate();
            thread = QJsonArray{};
            stream.clear();
            message.clear();
            pinnedMessage = {};
            setSelecting(false);
            setComposeContext({}, {});
            searchChat.setChecked(false);
            filterMessages();
        }
        peer = id;
        peerName = who;
        directory.setCurrentRow(-1);
        for (int i = 0; id && i < directory.count(); ++i) {
            if (directory.item(i)->data(Qt::UserRole).toLongLong() != id) continue;
            directory.setCurrentRow(i);
            break;
        }
        searchChat.setEnabled(id != 0);
        dialogActions.setVisible(id != 0);
        searchChat.setVisible(id != 0);
        stream.setVisible(id != 0);
        emptyChat.setVisible(id == 0);
        chatHeader.setVisible(id != 0);
        composerBar.setVisible(id != 0);
        if (id) peerAvatar.setPixmap(LineaStyle::avatar(who, 40, devicePixelRatioF()));
        older.setVisible(id && hasEarlier);
        recent.setVisible(id && before);
        message.setVisible(id != 0);
        emojiButton.setVisible(id != 0);
        sendButton.setVisible(id != 0);
        refreshPinnedLabel();
        if (thread.isEmpty()) older.setEnabled(false);
        recent.setEnabled(before > 0);
        title.setText(id ? "@" + who : "Выбери диалог");
        updateEncryptionControls();
        if (id) poll();
    }

    void filterDialogs()
    {
        auto query = filter.text().trimmed();
        if (query.startsWith('@'))
            query.remove(0, 1);
        int visible = 0;
        qint64 unread = 0;
        for (int index = 0; index < directory.count(); ++index) {
            auto *item = directory.item(index);
            const auto name = item->data(Qt::UserRole + 1).toString();
            const auto row = item->data(Qt::UserRole + 2).toJsonObject();
            const bool archived = row["archived"].toBool();
            const auto count = row["unread"].toInteger();
            if (!archived) unread += count;
            bool matches = false;
            switch (section) {
            case Section::Chats: matches = !archived && row["created"].toInteger() > 0; break;
            case Section::Unread: matches = !archived && count > 0; break;
            case Section::Contacts: matches = row["contact"].toBool(); break;
            case Section::Archive: matches = archived; break;
            case Section::Queue: matches = row["pending"].toBool(row["queued"].toBool()); break;
            }
            const bool show = matches && name.contains(query, Qt::CaseInsensitive);
            item->setHidden(!show);
            visible += show;
        }
        QString unreadLabel = "Новые";
        if (unread > 99)
            unreadLabel += " · 99+";
        else if (unread)
            unreadLabel += " · " + QString::number(unread);
        unreadChats.setText(unreadLabel);
        const QStringList emptyTexts{"Переписок пока нет.", "Непрочитанных сообщений нет.",
            "Добавь собеседника через меню диалога.", "В архиве пока пусто.", "Очередь пуста."};
        emptyDirectory.setText(query.isEmpty() ? emptyTexts[int(section)] : QString("Ничего не найдено."));
        emptyDirectory.setVisible(visible == 0);
        directory.setVisible(visible != 0);
    }

    void openDialogMenu(qint64 id, const QPoint &position)
    {
        if (!id) return;
        QJsonObject row;
        for (const auto &value : latest)
            if (value.toObject()["id"].toInteger() == id) {
                row = value.toObject();
                break;
            }
        QMenu menu(this);
        auto add = [this, &menu, id](const QString &label, const QString &action, bool value) {
            menu.addAction(label, this, [this, id, action, value] {
                request("/api/dialogs", payload({{"peer", id}, {"action", action}, {"value", int(value)}}),
                    [this, current = profile](const auto &, const QString &error) {
                        if (!self || current != profile) return;
                        status.setText(error);
                        poll();
                    });
            });
        };
        const bool contact = row["contact"].toBool();
        add(contact ? "Удалить из контактов" : "Добавить в контакты", "contact", !contact);
        if (row["created"].toInteger() > 0 || contact) {
            const bool pinned = row["pinned"].toBool();
            const bool archived = row["archived"].toBool();
            add(pinned ? "Открепить чат" : "Закрепить чат", "pin", !pinned);
            add(archived ? "Вернуть из архива" : "В архив", "archive", !archived);
        }
        menu.exec(position);
    }

    void markRead(const QJsonArray &rows)
    {
        if (before || !isActiveWindow() || !searchText.text().trimmed().isEmpty())
            return;
        for (auto it = rows.constEnd(); it != rows.constBegin();) {
            const auto row = (*--it).toObject();
            if (row["sender"].toInteger() != peer)
                continue;
            const auto id = row["id"].toInteger();
            if (id <= readThrough.value(peer)
                || (row["encrypted"].toBool() && (!keyPublished || !peerKeySaved)))
                return;
            readThrough.insert(peer, id);
            request("/api/dialogs", payload({{"peer", peer}, {"action", "read"}, {"value", id}}),
                [this, current = profile, other = peer, id](const auto &, const QString &error) {
                    if (self && current == profile && !error.isEmpty() && readThrough.value(other) == id)
                        readThrough.remove(other);
                });
            return;
        }
    }

    void filterMessages()
    {
        const auto query = searchText.text().trimmed();
        int matches = 0;
        bool dayMatches = false;
        for (int index = stream.count() - 1; index >= 0; --index) {
            auto *item = stream.item(index);
            const auto text = item->data(Qt::UserRole + 3);
            if (!text.isValid()) {
                item->setHidden(!query.isEmpty() && !dayMatches);
                dayMatches = false;
                continue;
            }
            const bool match = text.toString().contains(query, Qt::CaseInsensitive);
            matches += match;
            dayMatches = dayMatches || match;
            item->setHidden(!query.isEmpty() && !match);
        }
        older.setText(query.isEmpty() ? "Более ранние" : "Искать раньше");
        older.setVisible(peer && hasEarlier);
        recent.setVisible(peer && before);
        older.setEnabled(hasEarlier && !searchingEarlier);
        searchStatus.setVisible(!query.isEmpty());
        QString searchTextStatus;
        if (searchingEarlier)
            searchTextStatus = "Ищу в более ранних сообщениях…";
        else if (!searchNotice.isEmpty())
            searchTextStatus = searchNotice;
        else if (matches)
            searchTextStatus = QString("Совпадений на странице: %1").arg(matches);
        else
            searchTextStatus = "На этой странице совпадений нет.";
        searchStatus.setText(searchTextStatus);
        stream.alignMessages();
    }

    void cancelEarlierSearch()
    {
        ++searchRun;
        searchingEarlier = false;
        searchNotice.clear();
    }

    void findEarlier(qint64 cursor, const QString &query, int run, int chatGeneration)
    {
        request("/api/messages?peer=" + QString::number(peer) + "&before=" + QString::number(cursor), {},
            [this, cursor, query, run, chatGeneration](const auto &data, const QString &error) {
                // Запрос мог закончиться уже после изменения текста поиска или переключения чата.
                if (run != searchRun) return;
                if (generation != chatGeneration || !error.isEmpty()) {
                    cancelEarlierSearch();
                    if (!error.isEmpty()) searchNotice = error;
                    filterMessages();
                    return;
                }
                const auto rows = data.array();
                for (const auto &value : rows) {
                    if (!readableMessage(value.toObject()).contains(query, Qt::CaseInsensitive)) continue;
                    cancelEarlierSearch();
                    hasEarlier = false;
                    before = cursor;
                    ++generation;
                    filterMessages();
                    poll();
                    return;
                }
                if (rows.size() == 200) {
                    const auto next = rows.first().toObject()["id"].toInteger();
                    if (next > 0 && next < cursor) {
                        findEarlier(next, query, run, chatGeneration);
                        return;
                    }
                }
                cancelEarlierSearch();
                searchNotice = "В более ранних сообщениях совпадений нет.";
                filterMessages();
            });
    }

    void setSelecting(bool enabled)
    {
        selecting = enabled;
        stream.clearSelection();
        stream.setSelectionMode(enabled ? QAbstractItemView::MultiSelection : QAbstractItemView::SingleSelection);
        copySelection.setVisible(enabled);
        finishSelection.setVisible(enabled);
    }

    void setComposeContext(const QString &label, const QString &prefix, bool forward = false, const QString &author = {})
    {
        composePrefix = prefix;
        forwarding = forward;
        composeAuthor.setText(author);
        composeAuthor.setVisible(!author.isEmpty());
        composeLabel.setText(label);
        replyBar.setVisible(!label.isEmpty());
        if (!label.isEmpty()) message.setFocus();
    }

    void startReply(const QString &author, const QString &text, bool quote)
    {
        if (text.trimmed().isEmpty()) return;
        const auto prefix = ReplyText::prefix(author, text, quote);
        const auto preview = ReplyText::split(prefix).excerpt.simplified();
        setComposeContext(preview.size() > 160 ? preview.left(160) + "…" : preview, prefix, false, author);
    }

    void startForward(const QString &author, const QString &text)
    {
        QStringList recipients;
        for (const auto &item : latest)
            recipients.append(item.toObject()["name"].toString());
        bool accepted = false;
        const auto name = QInputDialog::getItem(this, "Переслать", "Выбери собеседника или введи точное @имя",
            recipients, 0, true, &accepted).trimmed();
        if (!accepted || name.isEmpty()) return;
        request("/api/people/find", payload({{"name", name}}),
            [this, current = profile, author, text](const auto &data, const QString &error) {
                if (!self || current != profile) return;
                status.setText(error);
                if (!error.isEmpty()) return;
                const auto recipient = data.object();
                chooseChat(recipient["id"].toInteger(), recipient["name"].toString());
                setComposeContext("Пересылка · " + text.simplified().left(80),
                    "Переслано от " + author + "\n" + text, true);
            });
    }

    void editMessage(const QJsonObject &row, const QString &text)
    {
        const auto recipient = peer;
        const auto user = self;
        bool accepted = false;
        const auto original = ReplyText::split(text);
        const auto edited = QInputDialog::getMultiLineText(this, "Изменить сообщение", "Текст сообщения",
            original.body, &accepted);
        if (!accepted || edited == original.body || edited.trimmed().isEmpty() || self != user || peer != recipient)
            return;
        const auto content = original.prefix + edited;
        if (content.toUtf8().size() > 4096) {
            status.setText("Сообщение слишком длинное (до 4096 байт).");
            return;
        }
        const auto trust = readPeerKeyTrust(settings, peerTrustEntry(peer));
        if (!keyPublished || !peerKeySaved || peerKey.isEmpty() || trust.key != peerKey) {
            status.setText("Ключ собеседника ещё не готов.");
            return;
        }
        const auto uuid = row["client_id"].toString();
        const auto cipher = deviceKey.encrypt(peerKey, self, peer, uuid, content);
        if (cipher.isEmpty()) {
            status.setText("Не удалось зашифровать изменение.");
            return;
        }
        request("/api/messages/edit", payload({{"id", row["id"]}, {"peer", peer}, {"client_id", uuid},
                {"edited", row["edited"].toInteger()}, {"body", cipher}}),
            [this, current = profile, recipient](const auto &, const QString &error) {
                if (!self || current != profile || recipient != peer) return;
                status.setText(error);
                poll();
            });
    }

    QString readableMessage(const QJsonObject &row) const
    {
        const auto body = row["body"].toString();
        const auto uuid = row["client_id"].toString();
        if (row["queued"].toBool())
            return deviceKey.decrypt(deviceKey.publicValue(), self, peer, "outbox/" + uuid, body);
        if (!row["encrypted"].toBool())
            return body;
        const auto known = readPeerKeyTrust(settings, peerTrustEntry(peer)).key;
        if (!keyPublished || known.isEmpty()) return {};
        const auto sender = row["sender"].toInteger();
        return deviceKey.decrypt(known, sender, sender == self ? peer : self, uuid, body);
    }

    void refreshPinnedLabel()
    {
        const bool present = peer && !pinnedMessage.isEmpty();
        if (present) {
            const auto text = readableMessage(pinnedMessage).simplified();
            pinnedLabel.setText("Закреплено · " + (text.isEmpty() ? QString("Зашифрованное сообщение") : text.left(100)));
        }
        pinnedLabel.setVisible(present);
        unpinButton.setVisible(present);
    }

    void changeMessagePin(qint64 id, bool pin)
    {
        request("/api/messages/pin", payload({{"peer", peer}, {"id", id}, {"action", pin ? "set" : "clear"}}),
            [this, current = profile, recipient = peer](const auto &data, const QString &error) {
                if (!self || current != profile || recipient != peer) return;
                status.setText(error);
                if (error.isEmpty()) {
                    pinnedMessage = data.object();
                    refreshPinnedLabel();
                }
            });
    }

    void openMessageMenu(const QListWidgetItem *item, const QPoint &position)
    {
        if (!item || !item->data(Qt::UserRole).isValid())
            return;
        const auto text = item->data(Qt::UserRole + 3).toString();
        const auto id = item->data(Qt::UserRole).toLongLong();
        const auto queued = item->data(Qt::UserRole + 2).toString();
        const bool own = item->data(Qt::UserRole + 1).toBool();
        const auto row = item->data(Qt::UserRole + 4).toJsonObject();
        const auto author = own ? account.text() : "@" + peerName;
        const auto excerpt = stream.selectedExcerpt(item);
        const auto reply = excerpt.isEmpty() ? ReplyText::split(text).body : excerpt;
        QMenu menu(&stream);
        if (!text.isEmpty()) {
            menu.addAction(LineaStyle::icon(LineaStyle::Icon::Reply, canvas.colors.muted), "Ответить", this,
                [this, author, reply, excerpt] { startReply(author, reply, !excerpt.isEmpty()); });
            if (!excerpt.isEmpty())
                menu.addAction("Цитировать выделенное", this, [this, author, excerpt] { startReply(author, excerpt, true); });
            menu.addSeparator();
            menu.addAction("Перевести…", this, [this, text] {
                if (QMessageBox::question(this, "Перевод", "Скопировать текст и открыть Google Переводчик? Вставь текст в переводчик вручную.")
                    != QMessageBox::Yes) return;
                QApplication::clipboard()->setText(text);
                if (!QDesktopServices::openUrl(QUrl("https://translate.google.com/")))
                    status.setText("Текст скопирован. Не удалось открыть переводчик.");
            });
            menu.addAction(LineaStyle::icon(LineaStyle::Icon::Copy, canvas.colors.muted),
                excerpt.isEmpty() ? "Копировать" : "Копировать выделенное", this,
                [text, excerpt] { QApplication::clipboard()->setText(excerpt.isEmpty() ? text : excerpt); });
        }
        if (own && id && row["encrypted"].toBool() && !text.isEmpty())
            menu.addAction("Изменить…", this, [this, row, text] { editMessage(row, text); });
        if (id) {
            const bool isPinned = pinnedMessage["id"].toInteger() == id;
            menu.addAction(LineaStyle::icon(LineaStyle::Icon::Pin, canvas.colors.muted),
                isPinned ? "Открепить" : "Закрепить", this,
                [this, id, isPinned] { changeMessagePin(id, !isPinned); });
        }
        if (!text.isEmpty())
            menu.addAction("Переслать…", this, [this, author, text] { startForward(author, text); });
        const auto identity = item->data(Qt::UserRole + 5).toString();
        menu.addAction("Выбрать", this, [this, identity] {
            setSelecting(true);
            for (int i = 0; i < stream.count(); ++i)
                if (stream.item(i)->data(Qt::UserRole + 5).toString() == identity)
                    stream.item(i)->setSelected(true);
        });
        if (own) {
            const auto user = self;
            menu.addSeparator();
            menu.addAction(LineaStyle::icon(LineaStyle::Icon::Trash, QColor("#e53935")),
                queued.isEmpty() ? "Удалить у всех…" : "Отменить отправку…", this,
                [this, id, queued, user] {
                    if (user != self || QMessageBox::question(this, "Удаление", queued.isEmpty()
                            ? "Удалить сообщение у обоих участников?" : "Отменить отправку сообщения?") != QMessageBox::Yes
                        || user != self)
                        return;
                    request(queued.isEmpty() ? "/api/messages/delete" : "/api/outbox/cancel",
                        queued.isEmpty() ? payload({{"id", id}}) : payload({{"client_id", queued}}),
                        [this, user](const auto &, const QString &error) {
                            if (user != self) return;
                            status.setText(error);
                            poll();
                        });
                });
        }
        const auto edited = row["edited"].toInteger();
        if (edited) {
            menu.addSeparator();
            menu.addAction("Изменено " + QDateTime::fromMSecsSinceEpoch(edited).toString("dd.MM.yyyy HH:mm"))->setEnabled(false);
        }
        menu.exec(position);
        stream.clearTextSelection();
    }

    QString peerTrustEntry(qint64 id) const
    {
        return "e2ee/" + profile + '/' + QString::number(id);
    }

    QString keyDirectory() const
    {
        return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/keys";
    }

    bool rememberPeer(qint64 id, const QString &key, bool manuallyVerified)
    {
        return rememberPeerKey(settings, peerTrustEntry(id), keyDirectory() + '/' + profile + ".trust.lock",
            key, manuallyVerified);
    }

    void updateEncryptionControls()
    {
        const auto trust = readPeerKeyTrust(settings, peerTrustEntry(peer));
        const bool usable = peer && keyPublished && peerKeySaved && !peerKey.isEmpty() && trust.key == peerKey;
        const bool canCompose = peer && !sending;
        sendButton.setEnabled(canCompose && keyPublished && (usable || (peerKeyMissing && trust.key.isEmpty())));
        message.setEnabled(peer != 0);
        message.setReadOnly(sending);
        emojiButton.setEnabled(canCompose);
        recoverKey.setVisible(self && !keyPublished && !activatingKey);
        importKeyButton.setVisible(self && !keyPublished && !activatingKey);
        verifyButton.setVisible(peer != 0);
        verifyButton.setEnabled(usable && !trust.manuallyVerified);
        if (!peer) peerStatus.clear();
        else if (!keyPublished)
            peerStatus.setText(activatingKey ? "Подготовка шифрования…" : "Для отправки восстанови ключ. Черновик можно набрать сейчас.");
        else if (peerKeyMissing && trust.key.isEmpty())
            peerStatus.setText("Сообщение отправится автоматически, когда у собеседника появится ключ.");
        else if (peerKey.isEmpty()) peerStatus.setText("Проверяем ключ собеседника…");
        else if (!trust.key.isEmpty() && trust.key != peerKey)
            peerStatus.setText("Ключ собеседника изменился. Отправка заблокирована.");
        else if (!usable) peerStatus.setText("Не удалось сохранить ключ собеседника. Отправка заблокирована.");
        else peerStatus.clear();
        peerStatus.setVisible(!peerStatus.text().isEmpty());
    }

    QString keyFile() const { return keyDirectory() + '/' + profile + ".key"; }

    static bool writeKeyFile(const QString &path, const QByteArray &data)
    {
        QSaveFile output(path);
        if (!output.open(QIODevice::WriteOnly))
            return false;
#ifndef Q_OS_WIN
        if (!output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
            return false;
#endif
        return output.write(data) == data.size() && output.commit();
    }

    void exportKey()
    {
        if (!self || !keyPublished) {
            status.setText("Ключ шифрования ещё не открыт.");
            return;
        }
        bool accepted = false;
        const auto passphrase = QInputDialog::getText(this, "Копия ключа",
            "Задай фразу для копии (от 12 символов). Она понадобится при импорте.",
            QLineEdit::Password, {}, &accepted);
        if (!accepted) return;
        const auto confirmation = QInputDialog::getText(this, "Копия ключа", "Повтори фразу для копии",
            QLineEdit::Password, {}, &accepted);
        if (!accepted) return;
        if (passphrase != confirmation || passphrase.size() < 12 || passphrase.size() > 256) {
            status.setText("Фразы должны совпадать и содержать от 12 до 256 символов.");
            return;
        }
        const auto path = QFileDialog::getSaveFileName(this, "Сохранить зашифрованный ключ",
            "pereklik-encrypted.key", "Зашифрованный ключ (*.key)");
        if (!path.isEmpty())
            status.setText(deviceKey.exportEncrypted(path, passphrase)
                ? "Копия сохранена. Для импорта нужна фраза копии." : "Не удалось сохранить копию.");
    }

    void importKey()
    {
        if (!self || keyPublished || activatingKey) {
            status.setText("Импорт доступен, пока ключ аккаунта закрыт.");
            return;
        }
        const auto path = QFileDialog::getOpenFileName(this, "Импорт зашифрованного ключа", {},
            "Зашифрованный ключ (*.key)");
        if (path.isEmpty()) return;
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || file.size() != 100) {
            status.setText("Файл ключа не подходит.");
            return;
        }
        const auto data = file.readAll();
        bool accepted = false;
        const auto phrase = QInputDialog::getText(this, "Импорт ключа", "Локальная фраза файла",
            QLineEdit::Password, {}, &accepted);
        if (!accepted) return;
        QTemporaryDir scratch;
        const auto verifiedCopy = std::make_shared<EndToEndKey>();
        if (!scratch.isValid() || !writeKeyFile(scratch.filePath("key"), data)
            || !verifiedCopy->unlock(scratch.filePath("key"), phrase, false)) {
            status.setText("Не удалось открыть копию. Проверь файл и локальную фразу.");
            return;
        }
        const auto candidate = verifiedCopy->publicValue();
        const auto current = profile;
        request("/api/keys/self", {}, [this, current, candidate, verifiedCopy](const auto &result, const QString &error) {
            if (!self || current != profile) return;
            if (!error.isEmpty() || result.object()["public_key"].toString() != candidate) {
                status.setText("Не удалось подтвердить, что файл принадлежит этому аккаунту.");
                return;
            }
            const auto path = keyFile();
            if (!QDir().mkpath(keyDirectory())) {
                status.setText("Не удалось создать каталог ключей.");
                return;
            }
            {
                QLockFile lock(path + ".setup");
                if (!lock.tryLock(0)) {
                    status.setText("Ключ настраивается в другом окне.");
                    return;
                }
                if (!saveDeviceKey(profile.toLatin1(), verifiedCopy->deviceKeyRecord())) {
                    status.setText("Не удалось сохранить копию в системном хранилище.");
                    return;
                }
            }
            activateKey();
        });
    }

    void openKeySettings()
    {
        if (!self) return;
        if (!keyPublished) {
            activateKey(true);
            return;
        }
        QInputDialog dialog(this);
        dialog.setWindowTitle("Твой публичный отпечаток");
        dialog.setLabelText("Передай этот отпечаток собеседнику вне «Переклика», например лично.");
        dialog.setTextValue(EndToEndKey::fingerprint(deviceKey.publicValue()));
        dialog.resize(640, dialog.height());
        dialog.exec();
    }

    void keyError(const QString &error)
    {
        activatingKey = false;
        keyButton.setEnabled(true);
        deviceKey.lock();
        status.setText(error);
        updateEncryptionControls();
    }

    void activateKey(bool prompt = false)
    {
        if (!self || keyPublished || activatingKey) return;
        if (!QDir().mkpath(keyDirectory())) {
            keyError("Не удалось создать каталог ключей.");
            return;
        }
        activatingKey = true;
        keyButton.setEnabled(false);
        updateEncryptionControls();
        const auto current = profile;
        request("/api/keys/self", {}, [this, current, prompt](const auto &data, const QString &error) {
            if (!self || current != profile) return;
            if (!error.isEmpty()) {
                keyError(error);
                return;
            }
            const auto remote = data.object()["public_key"].toString();
            QLockFile lock(keyFile() + ".setup");
            if (!lock.tryLock(0)) {
                keyError("Ключ настраивается в другом окне. Повтори через «Настройки».");
                return;
            }
            if (!loadAccountKey(remote, current, prompt))
                return;
            auto ready = [this, current](const auto &, const QString &publishError) {
                if (!self || current != profile) return;
                if (!publishError.isEmpty()) {
                    keyError(publishError);
                    return;
                }
                activatingKey = false;
                keyButton.setEnabled(true);
                keyPublished = true;
                keyButton.setText("Мой отпечаток");
                status.clear();
                thread = QJsonArray{};
                stream.clear();
                ++generation;
                updateEncryptionControls();
                poll();
            };
            if (remote.isEmpty())
                request("/api/keys", payload({{"public_key", deviceKey.publicValue()}}), ready);
            else
                ready(QJsonDocument{}, {});
        });
    }

    bool loadAccountKey(const QString &remote, const QString &current, bool prompt)
    {
        const QByteArray accountProfile = current.toLatin1();
        // Сначала восстанавливаем ключ из Keychain macOS или Windows Credential Manager.
        std::optional<QByteArray> saved = loadDeviceKey(accountProfile);
        if (!saved) {
            keyError("Открой системное хранилище ключей и нажми «Восстановить ключ».");
            return false;
        }
        if (!saved->isEmpty()) {
            if (deviceKey.restoreDeviceKey(std::move(*saved), remote))
                return true;
            keyError("Сохранённый ключ не совпадает с ключом аккаунта. Импортируй его копию.");
            return false;
        }

        const auto path = keyFile();
        if (QFile::exists(path)) {
            auto phrase = QString::fromUtf8(loadDevicePhrase(accountProfile));
            if (!phrase.isEmpty() && deviceKey.unlock(path, phrase, false)
                && (remote.isEmpty() || remote == deviceKey.publicValue()))
                return saveAccountKey(accountProfile);
            if (!prompt) {
                keyError("Найден старый ключ. Один раз введи его локальную фразу через «Восстановить ключ» или импортируй копию.");
                return false;
            }
            bool accepted = false;
            phrase = QInputDialog::getText(this, "Восстановление ключа",
                "Введи локальную фразу старого ключа. После этого ключ будет открываться автоматически.",
                QLineEdit::Password, {}, &accepted);
            if (!self || profile != current)
                return false;
            if (!accepted || !deviceKey.unlock(path, phrase, false)
                || (!remote.isEmpty() && remote != deviceKey.publicValue())) {
                keyError(accepted ? "Не удалось открыть старый ключ. Проверь локальную фразу или импортируй копию."
                                  : "Ключ закрыт. Восстанови его, когда будешь готов.");
                return false;
            }
        } else if (!remote.isEmpty()) {
            keyError("Ключ аккаунта создан на другом устройстве. Импортируй с него зашифрованную копию.");
            return false;
        } else if (!deviceKey.generate()) {
            keyError("Не удалось создать ключ шифрования.");
            return false;
        }
        return saveAccountKey(accountProfile);
    }

    bool saveAccountKey(const QByteArray &accountProfile)
    {
        if (saveDeviceKey(accountProfile, deviceKey.deviceKeyRecord()))
            return true;
        keyError("Не удалось сохранить ключ. Разблокируй системное хранилище ключей и повтори.");
        return false;
    }

    void verifyPeerKey()
    {
        const auto key = peerKey;
        const auto id = peer;
        const auto current = profile;
        bool accepted = false;
        auto entered = QInputDialog::getText(this, "Проверка ключа",
            "Попроси собеседника показать «Мой отпечаток» лично или через другой доверенный канал. Вставь его сюда.",
            QLineEdit::Normal, {}, &accepted).trimmed().toUpper();
        if (!accepted || !self || id != peer || current != profile || key != peerKey || !peerKeySaved
            || readPeerKeyTrust(settings, peerTrustEntry(id)).key != key)
            return;
        entered.remove(':');
        auto actual = EndToEndKey::fingerprint(key);
        actual.remove(':');
        if (entered != actual || actual.isEmpty()) {
            status.setText("Отпечаток не совпал. Ключ не подтверждён.");
            return;
        }
        if (!rememberPeer(id, key, true)) {
            status.setText("Не удалось сохранить ручную сверку.");
            return;
        }
        status.clear();
        updateEncryptionControls();
    }

    void send()
    {
        const QString draft = message.toPlainText();
        const QString prefix = composePrefix;
        QString content = prefix;
        if (forwarding && !draft.trimmed().isEmpty())
            content += "\n\n";
        content += draft;
        if (!sendButton.isEnabled() || readPeerKeyTrust(settings, peerTrustEntry(peer)).key != peerKey
            || (!forwarding && draft.trimmed().isEmpty())) return;
        message.setFocus();
        if (content.toUtf8().size() > 4096) {
            status.setText("Сообщение слишком длинное (до 4096 байт).");
            return;
        }
        if (pendingPeer != peer || pendingText != content || pendingId.isEmpty()) {
            pendingPeer = peer;
            pendingText = content;
            pendingId = QUuid::createUuid().toString(QUuid::WithoutBraces);
            pendingQueued = peerKeyMissing;
            if (pendingQueued) {
                // Пока нет ключа собеседника, очередь может открыть только отправитель.
                pendingCipher = deviceKey.encrypt(deviceKey.publicValue(), self, peer, "outbox/" + pendingId, pendingText);
            } else {
                pendingCipher = deviceKey.encrypt(peerKey, self, peer, pendingId, pendingText);
            }
        }
        if (pendingCipher.isEmpty()) {
            pendingId.clear();
            status.setText("Не удалось зашифровать сообщение. Оно не отправлено.");
            return;
        }
        sending = true;
        updateEncryptionControls();
        const auto current = profile;
        const auto recipient = peer;
        request(pendingQueued ? "/api/outbox" : "/api/messages",
            payload({{"peer", peer}, {"body", pendingCipher}, {"client_id", pendingId}}),
            [this, current, recipient, draft, prefix](const auto &, const QString &error) {
                finishSending(current, recipient, draft, prefix, error);
            });
    }

    void refreshOutbox()
    {
        if (refreshingOutbox) return;
        refreshingOutbox = true;
        const auto current = profile;
        request("/api/outbox", {}, [this, current](const auto &data, const QString &error) {
            sendWaitingMessages(current, data, error);
        });
    }

    void finishSending(const QString &current, qint64 recipient, const QString &draft,
                       const QString &prefix, const QString &error)
    {
        sending = false;
        updateEncryptionControls();
        // Если пользователь сменил профиль или чат, не трогаем новый черновик.
        if (!self || current != profile || recipient != peer) return;
        status.setText(error);
        if (error.isEmpty()) {
            pendingId.clear();
            pendingCipher.clear();
            if (message.toPlainText() == draft && composePrefix == prefix) {
                message.clear();
                setComposeContext({}, {});
            }
            pendingText.clear();
            if (before) {
                before = 0;
                ++generation;
            }
            poll();
        }
    }

    void sendWaitingMessages(const QString &current, const QJsonDocument &data, const QString &error)
    {
        refreshingOutbox = false;
        if (!self || current != profile || !error.isEmpty()) return;
        waiting = data.array();
        if (!keyPublished) return;
        for (const auto &value : waiting) {
            const auto row = value.toObject();
            const auto recipient = row["peer"].toInteger();
            const auto key = row["public_key"].toString();
            if (key.isEmpty() || !rememberPeer(recipient, key, false)) continue;
            const auto id = row["client_id"].toString();
            const auto text = deviceKey.decrypt(deviceKey.publicValue(), self, recipient,
                "outbox/" + id, row["body"].toString());
            if (text.isEmpty()) continue;
            const auto body = deviceKey.encrypt(key, self, recipient, id, text);
            if (body.isEmpty()) continue;
            refreshingOutbox = true;
            request("/api/messages", payload({{"peer", recipient}, {"body", body},
                {"client_id", id}, {"queued", 1}}), [this, current](const auto &, const QString &error) {
                refreshingOutbox = false;
                if (self && current == profile && error.isEmpty()) poll();
            });
            break;
        }
    }

    void updateDirectory(qint64 previousUser, const QJsonDocument &data, const QString &error)
    {
        fetchingDirectory = false;
        if (previousUser != self) return;
        if (!error.isEmpty()) { status.setText(error); return; }
        if (latest == data.array()) return;
        latest = data.array();
        directory.clear();
        for (const auto &value : latest) {
            const QJsonObject row = value.toObject();
            const QString who = row["name"].toString();
            const qint64 created = row["created"].toInteger();
            QString preview;
            if (!created)
                preview = "Сохранённый контакт";
            else if (row["queued"].toBool())
                preview = "Ожидает отправки";
            else if (row["encrypted"].toBool())
                preview = "Зашифрованное сообщение";
            else
                preview = row["body"].toString().simplified().left(56);
            auto *item = new QListWidgetItem(who + "\n" + preview, &directory);
            if (created)
                item->setToolTip(QDateTime::fromSecsSinceEpoch(created).toString("dd.MM.yyyy HH:mm"));
            item->setData(Qt::UserRole, row["id"].toInteger());
            item->setData(Qt::UserRole + 1, who);
            item->setData(Qt::UserRole + 2, row);
            item->setData(Qt::UserRole + 3, preview);
            const auto other = row["id"].toInteger();
            readThrough[other] = qMax(readThrough.value(other), row["read_through"].toInteger());
            if (row["id"].toInteger() == peer) directory.setCurrentItem(item);
        }
        filterDialogs();
    }

    void updatePeerKey(qint64 id, const QString &current, const QJsonDocument &data, const QString &error)
    {
        fetchingKey = false;
        if (!self || id != peer || current != profile) return;
        const auto value = error.isEmpty() ? data.object()["public_key"].toString() : QString();
        peerKeyMissing = error.isEmpty() && value.isEmpty();
        peerKey = EndToEndKey::fingerprint(value).isEmpty() ? QString() : value;
        const auto previous = readPeerKeyTrust(settings, peerTrustEntry(id)).key;
        peerKeySaved = !peerKey.isEmpty() && rememberPeer(id, peerKey, false);
        if (peerKeySaved && previous.isEmpty()) {
            thread = QJsonArray{};
            stream.clear();
            ++generation;
        }
        updateEncryptionControls();
        refreshPinnedLabel();
    }

    void updateThread(int current, const QJsonDocument &data, const QString &error)
    {
        fetchingThread = false;
        // Ответ от прежней страницы или чата нельзя выводить поверх нового.
        if (generation != current) return;
        if (!error.isEmpty()) {
            status.setText(error);
            return;
        }
        QJsonArray rows = data.array();
        hasEarlier = rows.size() == 200;
        older.setVisible(hasEarlier);
        recent.setVisible(before > 0);
        older.setEnabled(hasEarlier && !searchingEarlier);
        recent.setEnabled(before > 0);
        markRead(rows);
        if (!before) {
            for (const auto &value : waiting) {
                auto row = value.toObject();
                if (row["peer"].toInteger() != peer) continue;
                row["queued"] = true;
                row["sender"] = self;
                rows.append(row);
            }
        }
        if (thread == rows || stream.hasTextSelection()) return;
        const auto *bar = stream.verticalScrollBar();
        const bool bottom = thread.isEmpty() || bar->value() >= bar->maximum() - 2;
        const auto scroll = bar->value();
        const auto selected = stream.currentItem() ? stream.currentItem()->data(Qt::UserRole).toLongLong() : 0;
        const auto selectedQueued = stream.currentItem() ? stream.currentItem()->data(Qt::UserRole + 2).toString() : QString();
        QSet<QString> selectedMessages;
        if (selecting)
            for (const auto *item : stream.selectedItems())
                selectedMessages.insert(item->data(Qt::UserRole + 5).toString());
        thread = rows;
        stream.clear();
        QDate previousDay;
        for (const auto &value : thread) {
            const QJsonObject row = value.toObject();
            const qint64 id = row["id"].toInteger();
            const bool own = self == row["sender"].toInteger();
            const auto sent = QDateTime::fromSecsSinceEpoch(row["created"].toInteger());
            if (sent.date() != previousDay) {
                previousDay = sent.date();
                auto *separator = new QListWidgetItem(QLocale(QLocale::Russian).toString(previousDay, "d MMMM yyyy"), &stream);
                separator->setTextAlignment(Qt::AlignCenter);
                separator->setFlags(Qt::ItemIsEnabled);
            }
            const bool queued = row["queued"].toBool();
            QString stamp = sent.toString("HH:mm");
            if (queued)
                stamp = "Ожидает отправки";
            if (row["edited"].toInteger()) stamp += " · изменено";
            if (own && !queued) stamp += row["read"].toBool() ? "  ✓✓" : "  ✓";
            const QString readable = readableMessage(row);
            const auto reply = ReplyText::split(readable);
            QString content = reply.body;
            if (queued) {
                if (content.isEmpty()) content = "Зашифрованное сообщение в очереди";
            } else if (row["encrypted"].toBool()) {
                if (content.isEmpty()) {
                    if (keyPublished && !readPeerKeyTrust(settings, peerTrustEntry(peer)).key.isEmpty())
                        content = "Не удалось проверить зашифрованное сообщение";
                    else
                        content = "Зашифрованное сообщение · ожидается ключ собеседника";
                }
            } else {
                content = "[Старая история без сквозного шифрования] " + content;
            }
            auto *item = new QListWidgetItem((own ? "Ты · " : "Собеседник · ") + stamp + "\n" + content, &stream);
            item->setData(Qt::UserRole, id);
            item->setData(Qt::UserRole + 1, own);
            item->setData(Qt::UserRole + 3, readable);
            item->setData(Qt::UserRole + 4, row);
            const auto identity = queued ? "q" + row["client_id"].toString() : "m" + QString::number(id);
            item->setData(Qt::UserRole + 5, identity);
            if (queued) item->setData(Qt::UserRole + 2, row["client_id"].toString());
            item->setData(LineaStyle::MessageText, content);
            item->setData(LineaStyle::MessageTime, stamp);
            item->setData(LineaStyle::ReplyAuthor, reply.author);
            item->setData(LineaStyle::ReplyExcerpt, reply.excerpt);
            item->setTextAlignment(own ? Qt::AlignRight : Qt::AlignLeft);
            if (selecting)
                item->setSelected(selectedMessages.contains(identity));
            else if ((queued && row["client_id"].toString() == selectedQueued) || (!queued && id == selected))
                stream.setCurrentItem(item);
        }
        filterMessages();
        if (bottom) stream.scrollToBottom();
        else stream.verticalScrollBar()->setValue(scroll);
    }

    void poll()
    {
        if (!self) return;
        refreshOutbox();
        if (!fetchingDirectory) {
            fetchingDirectory = true;
            const auto previousUser = self;
            request("/api/contacts", {}, [this, previousUser](const auto &data, const QString &error) {
                updateDirectory(previousUser, data, error);
            });
        }
        if (peer && keyPublished && !fetchingKey && (!keyRefresh.isValid() || keyRefresh.hasExpired(8000))) {
            fetchingKey = true;
            keyRefresh.start();
            const auto id = peer;
            const auto current = profile;
            QUrlQuery query;
            query.addQueryItem("peer", QString::number(id));
            query.addQueryItem("name", peerName);
            request("/api/keys?" + query.toString(QUrl::FullyEncoded), {}, [this, id, current](const auto &data, const QString &error) {
                updatePeerKey(id, current, data, error);
            });
        }
        if (peer && !fetchingPin) {
            fetchingPin = true;
            request("/api/messages/pin?peer=" + QString::number(peer), {},
                [this, current = profile, recipient = peer](const auto &data, const QString &error) {
                    fetchingPin = false;
                    if (!self || current != profile || recipient != peer || !error.isEmpty()) return;
                    pinnedMessage = data.object();
                    refreshPinnedLabel();
                });
        }
        if (peer && !fetchingThread) {
            fetchingThread = true;
            const auto current = generation;
            request("/api/messages?peer=" + QString::number(peer) + "&before=" + QString::number(before), {},
                [this, current](const auto &data, const QString &error) {
                updateThread(current, data, error);
            });
        }
    }
};

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    app.setApplicationName("Linea");
    app.setApplicationDisplayName("Переклик");
    app.setOrganizationName("CourseMessenger");
    Linea window;
    window.show();
    return app.exec();
}
