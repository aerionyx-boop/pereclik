#pragma once

#include <QPainter>
#include <QStyledItemDelegate>

namespace ChatStyle {
constexpr int PreviewRole = Qt::UserRole + 1;

class DialogDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    QSize sizeHint(const QStyleOptionViewItem &, const QModelIndex &) const override
    {
        return {220, 66};
    }

    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const override
    {
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        const auto row = option.rect.adjusted(2, 2, -2, -2);
        const bool selected = option.state & QStyle::State_Selected;
        const bool hovered = option.state & QStyle::State_MouseOver;
        if (selected || hovered) {
            painter->setPen(Qt::NoPen);
            painter->setBrush(selected ? QColor("#e9e3fb") : QColor("#f4effa"));
            painter->drawRoundedRect(row, 13, 13);
        }

        const QString name = index.data(Qt::DisplayRole).toString();
        const QString preview = index.data(PreviewRole).toString();
        const QColor colors[] = {QColor("#6653a6"), QColor("#287772"), QColor("#aa526e"), QColor("#93602f")};
        const QRect avatar(row.left() + 9, row.center().y() - 20, 41, 41);
        painter->setPen(Qt::NoPen);
        painter->setBrush(colors[qHash(name, 0) % 4]);
        painter->drawEllipse(avatar);
        auto font = option.font;
        font.setBold(true);
        painter->setFont(font);
        painter->setPen(Qt::white);
        painter->drawText(avatar, Qt::AlignCenter, name.left(1).toUpper());

        const int x = avatar.right() + 11;
        const int width = row.right() - x - 8;
        painter->setPen(QColor("#241d35"));
        painter->drawText(QRect(x, row.top() + 10, width, 22), Qt::AlignVCenter,
            painter->fontMetrics().elidedText(name, Qt::ElideRight, width));
        font.setBold(false);
        painter->setFont(font);
        painter->setPen(QColor("#615971"));
        painter->drawText(QRect(x, row.top() + 33, width, 19), Qt::AlignVCenter,
            painter->fontMetrics().elidedText(preview, Qt::ElideRight, width));
        painter->restore();
    }
};

inline constexpr auto Sheet = R"QSS(
    QWidget#messenger { background: #eae3f4; color: #241d35; }
    QWidget#sidebar, QWidget#chatPanel { background: #fcfaff; border-radius: 19px; }
    QLabel { color: #30283e; }
    QLabel#status, QLabel#deliveryStatus { color: #5d546d; }
    QLabel#emptyChat { color: #44385a; background: #faf6ff; border-radius: 12px; padding: 12px 18px; }
    QListWidget { background: transparent; border: 0; outline: none; }
    QTextEdit#transcript {
        color: #241d35; border: 0; border-radius: 12px;
        background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #e8e1fa, stop:.51 #f2edf9, stop:1 #e2efee);
    }
    QLineEdit, QSpinBox {
        color: #241d35; background: #f4eff9; border: 1px solid #e4dbef;
        border-radius: 9px; padding: 7px 10px;
    }
    QLineEdit:focus, QSpinBox:focus { border-color: #7855b8; }
    QPushButton {
        color: #3e3157; background: #f0eaf8; border: 1px solid #e5dcee;
        border-radius: 9px; padding: 7px 10px;
    }
    QPushButton:hover { background: #e8ddf6; }
    QPushButton:checked, QPushButton#primary { color: white; background: #67469e; border: 1px solid #67469e; }
    QPushButton#primary:hover { background: #553584; }
    QPushButton:disabled, QPushButton#primary:disabled { color: #766d81; background: #efebf4; border-color: #e8e1ef; }
)QSS";
}
