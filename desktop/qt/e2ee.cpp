#include "e2ee.h"

#include <QCryptographicHash>
#include <QFile>
#include <QLockFile>
#include <QSaveFile>
#include <QSettings>
#include <QStringDecoder>
#include <sodium.h>
#include <utility>

namespace {
constexpr auto Encoding = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;
constexpr auto Decoding = QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors;
constexpr auto KeyMagic = "LINEA-KEY-1\n";
constexpr int MagicBytes = 12;

unsigned char *writable(QByteArray &value) { return reinterpret_cast<unsigned char *>(value.data()); }
const unsigned char *bytes(const QByteArray &value) { return reinterpret_cast<const unsigned char *>(value.constData()); }

QByteArray randomBytes(int size)
{
    QByteArray value(size, Qt::Uninitialized);
    randombytes_buf(value.data(), size);
    return value;
}

void wipe(QByteArray &value)
{
    // Затираем чувствительные байты перед освобождением буфера.
    sodium_memzero(value.data(), value.size());
    value.clear();
}

QByteArray decode(const QString &value)
{
    const QByteArray encoded = value.toLatin1();
    const QByteArray raw = QByteArray::fromBase64(encoded, Decoding);
    if (raw.toBase64(Encoding) != encoded)
        return {};
    return raw;
}

QByteArray context(qint64 sender, qint64 recipient, const QString &id)
{
    // Этот префикс шифруется вместе с текстом и привязывает его к участникам и отправке.
    QByteArray prefix = "Linea E2E v1\n";
    prefix += QByteArray::number(sender) + '\n';
    prefix += QByteArray::number(recipient) + '\n';
    prefix += id.toLatin1() + '\n';
    return prefix;
}

QByteArray wrappingKey(const QString &passphrase, const unsigned char *salt)
{
    // Argon2id выводит ключ для шифрования резервной копии закрытого ключа.
    QByteArray password = passphrase.toUtf8();
    QByteArray key(crypto_secretbox_KEYBYTES, Qt::Uninitialized);
    const int status = crypto_pwhash(writable(key), key.size(), password.constData(), password.size(),
        salt, 2, 64 * 1024 * 1024, crypto_pwhash_ALG_ARGON2ID13);
    wipe(password);
    if (status != 0)
        wipe(key);
    return key;
}
}

EndToEndKey::~EndToEndKey() { lock(); }

PeerKeyTrust readPeerKeyTrust(const QSettings &settings, const QString &entry)
{
    const QVariant stored = settings.value(entry);
    if (stored.metaType().id() == QMetaType::QString) {
        const QString key = stored.toString();
        return {key, !key.isEmpty()};
    }
    const QVariantMap record = stored.toMap();
    return {record.value("key").toString(), record.value("verified").toBool()};
}

bool rememberPeerKey(QSettings &settings, const QString &entry, const QString &lockPath,
                     const QString &advertised, bool manuallyVerified)
{
    if (EndToEndKey::fingerprint(advertised).isEmpty())
        return false;
    QLockFile lock(lockPath);
    if (!lock.tryLock(0))
        return false;
    settings.sync();
    if (settings.status() != QSettings::NoError)
        return false;
    // TOFU: запоминаем первое знакомство с ключом, замену отвергаем.
    const PeerKeyTrust stored = readPeerKeyTrust(settings, entry);
    if (!stored.key.isEmpty() && stored.key != advertised)
        return false;
    if (stored.key == advertised && (!manuallyVerified || stored.manuallyVerified))
        return true;
    settings.setValue(entry, QVariantMap{{"key", advertised}, {"verified", manuallyVerified}});
    settings.sync();
    return settings.status() == QSettings::NoError;
}

void EndToEndKey::lock()
{
    wipe(secret);
    ownPublic.clear();
}

bool EndToEndKey::generate()
{
    lock();
    if (sodium_init() < 0)
        return false;
    secret.resize(crypto_box_SECRETKEYBYTES);
    ownPublic.resize(crypto_box_PUBLICKEYBYTES);
    if (crypto_box_keypair(writable(ownPublic), writable(secret)) == 0)
        return true;
    lock();
    return false;
}

QByteArray EndToEndKey::deviceKeyRecord() const
{
    if (secret.size() != crypto_box_SECRETKEYBYTES)
        return {};
    return QByteArray(secret.constData(), secret.size());
}

bool EndToEndKey::restoreDeviceKey(QByteArray stored, const QString &expectedPublicKey)
{
    lock();
    if (sodium_init() < 0 || stored.size() != crypto_box_SECRETKEYBYTES) {
        wipe(stored);
        return false;
    }
    secret = std::move(stored);
    ownPublic.resize(crypto_box_PUBLICKEYBYTES);
    if (crypto_scalarmult_base(writable(ownPublic), bytes(secret)) == 0
        && (expectedPublicKey.isEmpty() || publicValue() == expectedPublicKey))
        return true;
    lock();
    return false;
}

bool EndToEndKey::unlock(const QString &path, const QString &passphrase, bool create)
{
    lock();
    if (sodium_init() < 0 || passphrase.size() < 12 || passphrase.size() > 256)
        return false;
    QLockFile guard(path + ".lock");
    if (!guard.tryLock(0))
        return false;
    QFile file(path);
    if (create == file.exists())
        return false;
    constexpr int HeaderBytes = MagicBytes + crypto_pwhash_SALTBYTES + crypto_secretbox_NONCEBYTES;
    constexpr int FileBytes = HeaderBytes + crypto_box_SECRETKEYBYTES + crypto_secretbox_MACBYTES;
    QByteArray stored;
    if (create) {
        stored = QByteArray(KeyMagic) + randomBytes(crypto_pwhash_SALTBYTES)
            + randomBytes(crypto_secretbox_NONCEBYTES);
    } else {
        if (!file.open(QIODevice::ReadOnly) || file.size() != FileBytes)
            return false;
        stored = file.read(FileBytes);
        if (stored.size() != FileBytes || !stored.startsWith(KeyMagic))
            return false;
    }
    QByteArray encryptionKey = wrappingKey(passphrase, bytes(stored) + MagicBytes);
    if (encryptionKey.isEmpty())
        return false;

    secret.resize(crypto_box_SECRETKEYBYTES);
    ownPublic.resize(crypto_box_PUBLICKEYBYTES);
    const unsigned char *nonce = bytes(stored) + MagicBytes + crypto_pwhash_SALTBYTES;
    bool success;
    if (create) {
        success = crypto_box_keypair(writable(ownPublic), writable(secret)) == 0;
        QByteArray encrypted(crypto_box_SECRETKEYBYTES + crypto_secretbox_MACBYTES, Qt::Uninitialized);
        if (success)
            success = crypto_secretbox_easy(writable(encrypted), bytes(secret), secret.size(), nonce,
                bytes(encryptionKey)) == 0;
        stored.append(encrypted);
        QSaveFile output(path);
        success = success && output.open(QIODevice::WriteOnly);
#ifndef Q_OS_WIN
        success = success && output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
        success = success && output.write(stored) == stored.size() && output.commit();
    } else {
        success = crypto_secretbox_open_easy(writable(secret), bytes(stored) + HeaderBytes,
            FileBytes - HeaderBytes, nonce, bytes(encryptionKey)) == 0;
        if (success)
            success = crypto_scalarmult_base(writable(ownPublic), bytes(secret)) == 0;
    }
    wipe(encryptionKey);
    if (!success)
        lock();
    return success;
}

QString EndToEndKey::randomPassphrase()
{
    if (sodium_init() < 0)
        return {};
    QByteArray random = randomBytes(32);
    const QString encoded = QString::fromLatin1(random.toBase64(Encoding));
    wipe(random);
    return encoded;
}

bool EndToEndKey::exportEncrypted(const QString &path, const QString &passphrase) const
{
    if (secret.size() != crypto_box_SECRETKEYBYTES || passphrase.size() < 12 || passphrase.size() > 256)
        return false;
    const QByteArray salt = randomBytes(crypto_pwhash_SALTBYTES);
    const QByteArray nonce = randomBytes(crypto_secretbox_NONCEBYTES);
    QByteArray key = wrappingKey(passphrase, bytes(salt));
    if (key.isEmpty())
        return false;
    QByteArray encrypted(secret.size() + crypto_secretbox_MACBYTES, Qt::Uninitialized);
    const bool sealed = crypto_secretbox_easy(writable(encrypted), bytes(secret), secret.size(), bytes(nonce),
        bytes(key)) == 0;
    wipe(key);
    if (!sealed)
        return false;
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return false;
#ifndef Q_OS_WIN
    if (!file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
        return false;
#endif
    const auto contents = QByteArray(KeyMagic) + salt + nonce + encrypted;
    return file.write(contents) == contents.size() && file.commit();
}

QString EndToEndKey::publicValue() const { return QString::fromLatin1(ownPublic.toBase64(Encoding)); }

QString EndToEndKey::fingerprint(const QString &publicValue)
{
    const QByteArray pub = decode(publicValue);
    if (pub.size() != crypto_box_PUBLICKEYBYTES)
        return {};
    const QByteArray digest = QCryptographicHash::hash(pub, QCryptographicHash::Sha256);
    return QString::fromLatin1(digest.toHex(':')).toUpper();
}

QString EndToEndKey::encrypt(const QString &peerKey, qint64 sender, qint64 recipient,
                            const QString &id, const QString &text) const
{
    const QByteArray pub = decode(peerKey);
    const QByteArray nonce = randomBytes(crypto_box_NONCEBYTES);
    QByteArray plain = context(sender, recipient, id) + text.toUtf8();
    QByteArray encrypted(plain.size() + crypto_box_MACBYTES, Qt::Uninitialized);
    bool success = false;
    if (secret.size() == crypto_box_SECRETKEYBYTES && pub.size() == crypto_box_PUBLICKEYBYTES) {
        success = crypto_box_easy(writable(encrypted), bytes(plain), plain.size(),
            bytes(nonce), bytes(pub), bytes(secret)) == 0;
    }
    wipe(plain);
    if (!success)
        return {};
    const QByteArray packet = nonce + encrypted;
    return "e2e1." + QString::fromLatin1(packet.toBase64(Encoding));
}

QString EndToEndKey::decrypt(const QString &peerKey, qint64 sender, qint64 recipient,
                            const QString &id, const QString &ciphertext) const
{
    if (!ciphertext.startsWith("e2e1.") || ciphertext.size() > 6000 || secret.size() != crypto_box_SECRETKEYBYTES)
        return {};
    const QByteArray pub = decode(peerKey);
    const QByteArray packet = decode(ciphertext.mid(5));
    constexpr int Overhead = crypto_box_NONCEBYTES + crypto_box_MACBYTES;
    if (pub.size() != crypto_box_PUBLICKEYBYTES || packet.size() <= Overhead)
        return {};
    QByteArray plain(packet.size() - Overhead, Qt::Uninitialized);
    const QByteArray expected = context(sender, recipient, id);
    QString result;
    const int opened = crypto_box_open_easy(writable(plain), bytes(packet) + crypto_box_NONCEBYTES,
        packet.size() - crypto_box_NONCEBYTES, bytes(packet), bytes(pub), bytes(secret));
    if (opened == 0 && plain.startsWith(expected)) {
        QStringDecoder decoder(QStringDecoder::Utf8);
        result = decoder(QByteArrayView(plain).sliced(expected.size()));
        if (decoder.hasError()) result.clear();
    }
    wipe(plain);
    return result;
}
