#include "e2ee.h"

#include <QCoreApplication>
#include <QSettings>
#include <QTemporaryDir>
#include <QTextStream>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto arguments = app.arguments();
    // Веб-тест обменивается с Qt файлами ключей через эти две команды.
    if (arguments.size() == 3 && (arguments[1] == "--write-fixture" || arguments[1] == "--read-fixture")) {
        EndToEndKey fixture;
        if (!fixture.unlock(arguments[2], "fixture passphrase only", arguments[1] == "--write-fixture"))
            return 1;
        QTextStream(stdout) << fixture.publicValue() << Qt::endl;
        return 0;
    }
    QTemporaryDir directory;
    EndToEndKey alice, bob, third;
    const auto aliceFile = directory.filePath("alice.key");
    const QString passphrase = "local test passphrase";
    if (!directory.isValid() || !alice.unlock(aliceFile, passphrase, true)
        || !bob.unlock(directory.filePath("bob.key"), passphrase, true)
        || !third.unlock(directory.filePath("third.key"), passphrase, true))
        return 1;

    const auto alicePublic = alice.publicValue();
    const auto bobPublic = bob.publicValue();
    const QString id = "b9cb3def-0a52-4639-9a38-4148b732c0aa";
    const QString text = "hello from local test";
    const auto cipher = alice.encrypt(bobPublic, 1, 2, id, text);
    if (cipher.isEmpty() || cipher.contains(text) || cipher == alice.encrypt(bobPublic, 1, 2, id, text))
        return 2;
    if (bob.decrypt(alicePublic, 1, 2, id, cipher) != text
        || alice.decrypt(bobPublic, 1, 2, id, cipher) != text)
        return 3;
    auto changed = cipher;
    // Проверяем отклонение изменённого пакета и неверного контекста.
    changed[10] = changed[10] == 'A' ? 'B' : 'A';
    if (!third.decrypt(alicePublic, 1, 2, id, cipher).isEmpty()
        || !bob.decrypt(alicePublic, 1, 2, id, changed).isEmpty()
        || !bob.decrypt(alicePublic, 2, 1, id, cipher).isEmpty()
        || !bob.decrypt(alicePublic, 1, 2, "wrong ID", cipher).isEmpty())
        return 4;

    alice.lock();
    if (alice.unlock(aliceFile, "another passphrase", false) || !alice.publicValue().isEmpty()
        || alice.unlock(aliceFile, passphrase, true)
        || !alice.unlock(aliceFile, passphrase, false) || alice.publicValue() != alicePublic
        || alice.decrypt(bobPublic, 1, 2, id, cipher) != text)
        return 5;

    // Первый ключ переживает перезапуск, заменить его нельзя даже ручной сверкой.
    QSettings settings(directory.filePath("trust.ini"), QSettings::IniFormat);
    const auto lock = directory.filePath("trust.lock");
    const QString peer = "e2ee/profile/2";
    const QString other = "e2ee/profile/3";
    if (rememberPeerKey(settings, peer, lock, "invalid", false)
        || !rememberPeerKey(settings, peer, lock, bobPublic, false))
        return 6;
    QSettings reloaded(settings.fileName(), QSettings::IniFormat);
    if (readPeerKeyTrust(reloaded, peer).key != bobPublic || readPeerKeyTrust(reloaded, peer).manuallyVerified
        || rememberPeerKey(reloaded, peer, lock, third.publicValue(), false)
        || rememberPeerKey(reloaded, peer, lock, third.publicValue(), true)
        || readPeerKeyTrust(reloaded, peer).key != bobPublic)
        return 7;
    if (!rememberPeerKey(reloaded, peer, lock, bobPublic, true)
        || !rememberPeerKey(reloaded, peer, lock, bobPublic, false)
        || !readPeerKeyTrust(reloaded, peer).manuallyVerified)
        return 8;
    reloaded.setValue(other, third.publicValue());
    reloaded.sync();
    if (!rememberPeerKey(reloaded, other, lock, third.publicValue(), false)
        || !readPeerKeyTrust(reloaded, other).manuallyVerified)
        return 9;

    const auto generatedPhrase = EndToEndKey::randomPassphrase();
    const auto generatedFile = directory.filePath("automatic.key");
    const auto transferFile = directory.filePath("transfer.key");
    EndToEndKey automatic, transferred;
    if (generatedPhrase.size() != 43 || generatedPhrase == EndToEndKey::randomPassphrase()
        || !automatic.unlock(generatedFile, generatedPhrase, true)
        || !automatic.exportEncrypted(transferFile, passphrase))
        return 10;
    const auto generatedPublic = automatic.publicValue();
    automatic.lock();
    if (!automatic.unlock(generatedFile, generatedPhrase, false) || automatic.publicValue() != generatedPublic
        || transferred.unlock(transferFile, generatedPhrase, false)
        || !transferred.unlock(transferFile, passphrase, false) || transferred.publicValue() != generatedPublic)
        return 11;

    const auto queued = alice.encrypt(alicePublic, 1, 2, "outbox/" + id, text);
    if (queued.isEmpty() || alice.decrypt(alicePublic, 1, 2, "outbox/" + id, queued) != text
        || !alice.decrypt(alicePublic, 1, 3, "outbox/" + id, queued).isEmpty()
        || !alice.decrypt(alicePublic, 1, 2, id, queued).isEmpty()
        || !bob.decrypt(alicePublic, 1, 2, "outbox/" + id, queued).isEmpty())
        return 12;

    EndToEndKey savedKey, reopened;
    if (!savedKey.generate() || savedKey.publicValue().isEmpty())
        return 13;
    const auto savedPublicKey = savedKey.publicValue();
    const auto firstMessage = savedKey.encrypt(bobPublic, 1, 2, id, text);
    if (reopened.restoreDeviceKey(savedKey.deviceKeyRecord(), alicePublic)
        || !reopened.publicValue().isEmpty()
        || !reopened.restoreDeviceKey(savedKey.deviceKeyRecord(), savedPublicKey))
        return 14;
    savedKey.lock();
    if (reopened.publicValue() != savedPublicKey
        || reopened.decrypt(bobPublic, 1, 2, id, firstMessage) != text)
        return 15;
    if (!reopened.restoreDeviceKey(alice.deviceKeyRecord(), alicePublic)
        || reopened.decrypt(bobPublic, 1, 2, id, cipher) != text
        || reopened.restoreDeviceKey({}, alicePublic) || !reopened.publicValue().isEmpty())
        return 16;
}
