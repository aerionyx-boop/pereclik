#pragma once

#include <QByteArray>
#include <QString>

class QSettings;

struct PeerKeyTrust {
    QString key;
    bool manuallyVerified = false;
};

PeerKeyTrust readPeerKeyTrust(const QSettings &settings, const QString &entry);
bool rememberPeerKey(QSettings &settings, const QString &entry, const QString &lockPath,
                     const QString &advertised, bool manuallyVerified);

class EndToEndKey {
public:
    ~EndToEndKey();
    EndToEndKey() = default;
    EndToEndKey(const EndToEndKey &) = delete;
    EndToEndKey &operator=(const EndToEndKey &) = delete;

    bool unlock(const QString &path, const QString &passphrase, bool create);
    bool generate();
    bool restoreDeviceKey(QByteArray stored, const QString &expectedPublicKey);
    QByteArray deviceKeyRecord() const;
    bool exportEncrypted(const QString &path, const QString &passphrase) const;
    static QString randomPassphrase();
    void lock();
    QString publicValue() const;
    static QString fingerprint(const QString &publicValue);
    QString encrypt(const QString &peerKey, qint64 sender, qint64 recipient,
                    const QString &id, const QString &text) const;
    QString decrypt(const QString &peerKey, qint64 sender, qint64 recipient,
                    const QString &id, const QString &ciphertext) const;

private:
    QByteArray secret;
    QByteArray ownPublic;
};
