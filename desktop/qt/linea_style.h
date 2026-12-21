#pragma once

#include <QDateTime>
#include <QIcon>
#include <QJsonObject>
#include <QListWidget>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPersistentModelIndex>
#include <QPushButton>
#include <QStyledItemDelegate>
#include <QTextLayout>
#include <QtMath>

namespace LineaStyle {

constexpr int MessageText = Qt::UserRole + 6;
constexpr int MessageTime = Qt::UserRole + 7;
constexpr int ReplyAuthor = Qt::UserRole + 8;
constexpr int ReplyExcerpt = Qt::UserRole + 9;

struct Colors {
    QColor page, surface, soft, ink, muted, line, accent, active, mine, start, end, date;
    int messageSize = 15;

    void set(bool dark, int accentIndex, int textSize)
    {
        const QColor accents[] = {"#7658ad", "#2d827a", "#3390ec"};
        const QColor activeColors[] = {"#64449d", "#226e67", "#2673bd"};
        accent = accents[qBound(0, accentIndex, 2)];
        active = activeColors[qBound(0, accentIndex, 2)];
        page = QColor(dark ? "#121b23" : "#edf2f6");
        surface = QColor(dark ? "#18232d" : "#ffffff");
        soft = QColor(dark ? "#23313d" : "#f4f4f5");
        ink = QColor(dark ? "#f0f5fa" : "#111b21");
        muted = QColor(dark ? "#abb9c5" : "#656d73");
        line = QColor(dark ? "#344553" : "#dfe1e5");
        mine = QColor(dark ? "#234762" : "#e3f2fd");
        start = QColor(dark ? "#233747" : "#d5e4f3");
        end = QColor(dark ? "#263d37" : "#e3f0d8");
        date = QColor(dark ? "#455d6b" : "#607782");
        messageSize = 15 + 3 * qMax(0, textSize);
    }
};

inline QPixmap avatar(const QString &name, int size, qreal ratio)
{
    const QColor backgrounds[] = {"#dcf0ff", "#d8f1e7", "#eddef8", "#fbe0d5", "#dde6fc"};
    const QColor inks[] = {"#1a4770", "#236053", "#653d80", "#8a482f", "#315783"};
    const auto index = qHash(name.toCaseFolded(), 0) % 5;
    QPixmap result(qRound(size * ratio), qRound(size * ratio));
    result.setDevicePixelRatio(ratio);
    result.fill(Qt::transparent);
    QPainter painter(&result);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    painter.setBrush(backgrounds[index]);
    painter.drawEllipse(QRectF(0, 0, size, size));
    auto font = painter.font();
    font.setBold(true);
    font.setPixelSize(size / 2);
    painter.setFont(font);
    painter.setPen(inks[index]);
    painter.drawText(QRect(0, 0, size, size), Qt::AlignCenter, name.left(1).toUpper());
    return result;
}

enum class Icon { Menu, Find, NewChat, More, Smile, Send, Reply, Copy, Pin, Trash };

inline QIcon icon(Icon shape, const QColor &color)
{
    QIcon result;
    for (const int ratio : {1, 2}) {
        QPixmap pixmap(22 * ratio, 22 * ratio);
        pixmap.setDevicePixelRatio(ratio);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(color, 1.65, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        switch (shape) {
        case Icon::Menu:
            for (const int y : {5, 11, 17}) painter.drawLine(4, y, 18, y);
            break;
        case Icon::Find:
            painter.drawEllipse(QRectF(4, 4, 11, 11));
            painter.drawLine(14, 14, 19, 19);
            break;
        case Icon::NewChat:
            painter.drawRoundedRect(QRectF(3, 3, 16, 16), 5, 5);
            painter.drawLine(7, 11, 15, 11);
            painter.drawLine(11, 7, 11, 15);
            break;
        case Icon::More:
            painter.setBrush(color);
            for (const int x : {5, 11, 17}) painter.drawEllipse(QPointF(x, 11), .8, .8);
            break;
        case Icon::Smile:
            painter.drawEllipse(QRectF(3, 3, 16, 16));
            painter.drawPoint(8, 9);
            painter.drawPoint(14, 9);
            painter.drawArc(QRectF(7, 9, 8, 7), 180 * 16, 180 * 16);
            break;
        case Icon::Send:
            painter.drawPolygon(QPolygonF{{3, 10}, {19, 3}, {13, 19}, {10, 12}});
            painter.drawLine(10, 12, 19, 3);
            break;
        case Icon::Reply: {
            QPainterPath arrow;
            arrow.moveTo(9, 4);
            arrow.lineTo(3, 10);
            arrow.lineTo(9, 16);
            arrow.lineTo(9, 12);
            arrow.cubicTo(16, 12, 17, 15, 19, 18);
            arrow.cubicTo(19, 11, 16, 8, 9, 8);
            arrow.closeSubpath();
            painter.drawPath(arrow);
            break;
        }
        case Icon::Copy:
            painter.drawPolyline(QPolygonF{{7, 15}, {3, 15}, {3, 3}, {15, 3}, {15, 7}});
            painter.drawRoundedRect(QRectF(7, 7, 12, 12), 2, 2);
            break;
        case Icon::Pin:
            painter.drawPolygon(QPolygonF{{12, 3}, {19, 10}, {15, 11}, {13, 14}, {13, 16}, {6, 9}, {9, 9}, {11, 7}});
            painter.drawLine(9, 13, 4, 18);
            break;
        case Icon::Trash:
            painter.drawPolyline(QPolygonF{{5, 6}, {6, 19}, {16, 19}, {17, 6}});
            painter.drawLine(4, 6, 18, 6);
            painter.drawPolyline(QPolygonF{{8, 6}, {8, 3}, {14, 3}, {14, 6}});
            painter.drawLine(9, 9, 9, 16);
            painter.drawLine(13, 9, 13, 16);
            break;
        }
        painter.end();
        result.addPixmap(pixmap);
    }
    return result;
}

class Canvas final : public QWidget {
public:
    using QWidget::QWidget;
    Colors colors;

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter painter(this);
        QPainterPath outline;
        outline.addRoundedRect(rect(), 18, 18);
        painter.setClipPath(outline);
        QLinearGradient gradient(rect().topLeft(), rect().bottomRight());
        gradient.setColorAt(0, colors.start);
        gradient.setColorAt(1, colors.end);
        painter.fillRect(rect(), gradient);
        auto dots = colors.muted;
        dots.setAlpha(27);
        painter.setPen(dots);
        for (int y = 10; y < height(); y += 21)
            for (int x = 10; x < width(); x += 21)
                painter.drawPoint(x, y);
    }
};

class MessageView final : public QListWidget {
public:
    using QListWidget::QListWidget;

    QPair<int, int> textRange(const QModelIndex &index) const
    {
        return index == textIndex ? qMakePair(qMin(anchor, cursor), qMax(anchor, cursor)) : qMakePair(0, 0);
    }

    QString selectedExcerpt(const QListWidgetItem *item) const
    {
        auto [start, end] = textRange(indexFromItem(item));
        return item->data(MessageText).toString().mid(start, end - start).trimmed();
    }

    bool hasTextSelection() const { return textIndex.isValid() && (dragging || anchor != cursor); }

    void clearTextSelection()
    {
        textIndex = QPersistentModelIndex();
        viewport()->update();
    }

    void alignMessages()
    {
        int contentHeight = 0;
        const auto available = viewport()->height() + viewportMargins().top();
        for (int row = 0; row < count() && contentHeight < available; ++row)
            if (!item(row)->isHidden()) contentHeight += qMax(0, sizeHintForRow(row));
        const int space = contentHeight ? qMax(0, available - contentHeight) : 0;
        if (space != viewportMargins().top()) setViewportMargins(0, space, 0, 0);
    }

protected:
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void resizeEvent(QResizeEvent *event) override
    {
        QListWidget::resizeEvent(event);
        alignMessages();
    }

private:
    QPersistentModelIndex textIndex;
    int anchor = 0, cursor = 0;
    bool dragging = false;
};

// Делегат рисует строки диалогов из данных модели, без отдельных виджетов.
class DialogRows final : public QStyledItemDelegate {
public:
    DialogRows(QListWidget *view, const Colors &colors) : QStyledItemDelegate(view), colors(colors) {}

    QSize sizeHint(const QStyleOptionViewItem &, const QModelIndex &) const override { return {220, 65}; }

    void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        const auto row = option.rect.adjusted(0, 2, 0, -2);
        const auto name = index.data(Qt::UserRole + 1).toString();
        const auto data = index.data(Qt::UserRole + 2).toJsonObject();
        const auto selected = option.state.testFlag(QStyle::State_Selected);
        const auto unread = data["unread"].toInteger();
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setPen(Qt::NoPen);
        if (selected || option.state.testFlag(QStyle::State_MouseOver)) {
            painter->setBrush(selected ? colors.active : colors.soft);
            painter->drawRoundedRect(row, 11, 11);
        }

        painter->drawPixmap(row.left() + 8, row.center().y() - 24, avatar(name, 48, painter->device()->devicePixelRatioF()));
        const int textX = row.left() + 66;
        const int infoWidth = 52;
        const int textWidth = qMax(1, row.right() - textX - infoWidth);
        auto font = option.font;
        font.setPixelSize(14);
        font.setBold(true);
        painter->setFont(font);
        painter->setPen(selected ? Qt::white : colors.ink);
        painter->drawText(QRect(textX, row.top() + 10, textWidth, 20), Qt::AlignVCenter,
            painter->fontMetrics().elidedText(name, Qt::ElideRight, textWidth));
        font.setPixelSize(12);
        font.setBold(false);
        painter->setFont(font);
        painter->setPen(selected ? Qt::white : colors.muted);
        painter->drawText(QRect(textX, row.top() + 32, textWidth, 18), Qt::AlignVCenter,
            painter->fontMetrics().elidedText(index.data(Qt::UserRole + 3).toString(), Qt::ElideRight, textWidth));
        const auto created = data["created"].toInteger();
        if (created)
            painter->drawText(row.adjusted(0, 11, -9, 0), Qt::AlignRight | Qt::AlignTop,
                QDateTime::fromSecsSinceEpoch(created).toString("HH:mm"));
        if (unread) {
            const auto badge = unread > 99 ? QString("99+") : QString::number(unread);
            const auto width = qMax(20, painter->fontMetrics().horizontalAdvance(badge) + 10);
            const QRect label(row.right() - width - 8, row.top() + 33, width, 18);
            painter->setPen(Qt::NoPen);
            painter->setBrush(selected ? QColor(Qt::white) : colors.active);
            painter->drawRoundedRect(label, 9, 9);
            painter->setPen(selected ? colors.active : QColor(Qt::white));
            painter->drawText(label, Qt::AlignCenter, badge);
        } else if (data["pinned"].toBool()) {
            const int x = row.right() - 15, y = row.top() + 38;
            painter->setPen(QPen(selected ? QColor(Qt::white) : colors.muted, 1.3));
            painter->drawLine(x - 3, y - 3, x + 3, y + 3);
            painter->drawLine(x + 2, y - 5, x + 5, y - 2);
            painter->drawLine(x + 3, y - 4, x, y - 1);
            painter->drawLine(x, y, x - 5, y + 5);
        }
        painter->restore();
    }

private:
    const Colors &colors;
};

// Размер и отрисовка пузыря используют один расчёт переноса текста.
class MessageRows final : public QStyledItemDelegate {
public:
    MessageRows(MessageView *view, const Colors &colors) : QStyledItemDelegate(view), view(view), colors(colors) {}

    QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        if (!index.data(Qt::UserRole).isValid()) return {1, 37};
        const auto font = bodyFont(option.font);
        const auto text = index.data(MessageText).toString();
        const auto width = bubbleWidth(option, index) - 24;
        return {1, qCeil(layoutText(font, text, width)) + replySpace(option, index, width) + 32};
    }

    int textPosition(const QModelIndex &index, const QRect &row, const QPoint &point, bool strict) const
    {
        if (index.data(Qt::UserRole + 3).toString().isEmpty() || index.data(MessageText).toString().isEmpty()) return -1;
        QStyleOptionViewItem option;
        option.font = view->font();
        option.rect = row;
        auto content = bubbleRect(option, index).adjusted(12, 7, -12, -20);
        content.adjust(0, replySpace(option, index, content.width()), 0, 0);
        if (strict && !content.contains(point)) return -1;
        const auto local = point - content.topLeft();
        int cursor = 0;
        layoutText(bodyFont(option.font), index.data(MessageText).toString(), content.width(),
            nullptr, {}, {}, local, &cursor);
        return cursor;
    }

    void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        auto small = option.font;
        small.setPixelSize(11);
        painter->setFont(small);
        if (!index.data(Qt::UserRole).isValid()) {
            const auto text = index.data(Qt::DisplayRole).toString();
            const auto width = painter->fontMetrics().horizontalAdvance(text) + 20;
            const QRect pill(option.rect.center().x() - width / 2, option.rect.center().y() - 10, width, 21);
            painter->setPen(Qt::NoPen);
            painter->setBrush(colors.date);
            painter->drawRoundedRect(pill, 10, 10);
            painter->setPen(Qt::white);
            painter->drawText(pill, Qt::AlignCenter, text);
            painter->restore();
            return;
        }

        const auto own = index.data(Qt::UserRole + 1).toBool();
        const auto bubble = bubbleRect(option, index);
        const bool selected = option.state.testFlag(QStyle::State_Selected);
        painter->setPen(selected ? QPen(colors.accent, 2) : QPen(QColor(0, 0, 0, 19)));
        painter->setBrush(own ? colors.mine : colors.surface);
        QPainterPath outline;
        outline.addRoundedRect(bubble, 12, 12);
        // Меньший радиус со стороны автора отличает последний пузырь в группе.
        const auto next = index.siblingAtRow(index.row() + 1);
        if (!next.data(Qt::UserRole).isValid() || next.data(Qt::UserRole + 1).toBool() != own) {
            QPainterPath corner;
            corner.addRoundedRect(QRectF(own ? bubble.right() - 13 : bubble.left(),
                bubble.bottom() - 13, 14, 14), 4, 4);
            outline = outline.united(corner);
        }
        painter->drawPath(outline);

        const auto text = index.data(MessageText).toString();
        QRect content = bubble.adjusted(12, 7, -12, -20);
        const int quoteSpace = replySpace(option, index, content.width());
        if (quoteSpace) {
            const QRect quoted(content.left(), content.top(), content.width(), quoteSpace - 6);
            auto tint = colors.accent;
            tint.setAlpha(own ? 44 : 26);
            painter->setPen(Qt::NoPen);
            painter->setBrush(tint);
            painter->drawRoundedRect(quoted, 7, 7);
            painter->setBrush(colors.accent);
            painter->drawRoundedRect(QRect(quoted.left(), quoted.top(), 3, quoted.height()), 2, 2);
            const auto font = quoteFont(option.font);
            auto authorFont = font;
            authorFont.setBold(true);
            painter->setFont(authorFont);
            painter->setPen(colors.active);
            const auto author = QFontMetrics(authorFont).elidedText(index.data(ReplyAuthor).toString(),
                Qt::ElideRight, quoted.width() - 16);
            painter->drawText(quoted.adjusted(9, 5, -7, 0), Qt::AlignLeft | Qt::AlignTop, author);
            painter->setPen(colors.ink);
            layoutText(font, index.data(ReplyExcerpt).toString(), quoted.width() - 16, painter,
                quoted.topLeft() + QPoint(9, 6 + QFontMetrics(font).height()));
            content.adjust(0, quoteSpace, 0, 0);
        }
        painter->setFont(bodyFont(option.font));
        painter->setPen(colors.ink);
        layoutText(painter->font(), text, content.width(), painter, content.topLeft(), view->textRange(index));
        painter->setFont(small);
        painter->setPen(colors.muted);
        painter->drawText(bubble.adjusted(12, 0, -12, -4), Qt::AlignRight | Qt::AlignBottom,
            index.data(MessageTime).toString());
        painter->restore();
    }

private:
    MessageView *view;
    const Colors &colors;

    QFont bodyFont(QFont font) const
    {
        font.setPixelSize(colors.messageSize);
        return font;
    }

    QFont quoteFont(QFont font) const
    {
        font.setPixelSize(colors.messageSize - 1);
        return font;
    }

    int replySpace(const QStyleOptionViewItem &option, const QModelIndex &index, int width) const
    {
        const auto quote = index.data(ReplyExcerpt).toString();
        if (quote.isEmpty()) return 0;
        const auto font = quoteFont(option.font);
        return QFontMetrics(font).height() + qCeil(layoutText(font, quote, width - 16)) + 18;
    }

    QRect bubbleRect(const QStyleOptionViewItem &option, const QModelIndex &index) const
    {
        const int width = bubbleWidth(option, index);
        const int inset = qMax(12, (option.rect.width() - 720) / 2);
        const bool own = index.data(Qt::UserRole + 1).toBool();
        return {own ? option.rect.right() - inset - width + 1 : option.rect.left() + inset,
            option.rect.top() + 2, width, option.rect.height() - 5};
    }

    static qreal layoutText(const QFont &font, const QString &text, int width,
                            QPainter *painter = nullptr, const QPointF &position = {},
                            QPair<int, int> selected = {}, const QPoint &hit = {}, int *cursor = nullptr)
    {
        QTextOption options;
        options.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
        const QFontMetricsF metrics(font);
        qreal height = 0;
        int offset = 0;
        if (cursor) *cursor = int(text.size());
        for (const auto &paragraph : text.split('\n')) {
            if (paragraph.isEmpty()) {
                if (cursor && hit.y() < height + metrics.lineSpacing()) {
                    *cursor = offset;
                    return height;
                }
                height += metrics.lineSpacing();
                ++offset;
                continue;
            }
            QTextLayout layout(paragraph, font);
            layout.setTextOption(options);
            layout.beginLayout();
            for (auto line = layout.createLine(); line.isValid(); line = layout.createLine()) {
                line.setLineWidth(width);
                line.setPosition(QPointF(0, height));
                height += line.height();
                if (cursor && hit.y() < height) {
                    // Qt переводит координату мыши в позицию символа на перенесённой строке.
                    *cursor = offset + line.xToCursor(hit.x());
                    layout.endLayout();
                    return height;
                }
            }
            layout.endLayout();
            if (painter) {
                QList<QTextLayout::FormatRange> highlights;
                const int start = qMax(0, selected.first - offset);
                const int end = qMin(int(paragraph.size()), selected.second - offset);
                if (end > start) {
                    QTextCharFormat format;
                    format.setBackground(QColor("#acd5fc"));
                    format.setForeground(QColor("#132d48"));
                    highlights.append({start, end - start, format});
                }
                layout.draw(painter, position, highlights);
            }
            offset += int(paragraph.size()) + 1;
        }
        return height;
    }

    int bubbleWidth(const QStyleOptionViewItem &option, const QModelIndex &index) const
    {
        const auto text = index.data(MessageText).toString();
        const QFontMetricsF metrics(bodyFont(option.font));
        int preferred = 0;
        for (const auto &line : text.split('\n')) preferred = qMax(preferred, qCeil(metrics.horizontalAdvance(line)));
        const QFontMetricsF quoteMetrics(quoteFont(option.font));
        for (const auto &line : index.data(ReplyExcerpt).toString().split('\n'))
            if (!line.isEmpty()) preferred = qMax(preferred, qCeil(quoteMetrics.horizontalAdvance(line)) + 16);
        auto font = option.font;
        font.setPixelSize(11);
        preferred = qMax(preferred, QFontMetrics(font).horizontalAdvance(index.data(MessageTime).toString()));
        const int allowed = qMax(100, qMin(580, view->viewport()->width() * 4 / 5));
        return qBound(75, preferred + 24, allowed);
    }
};

inline void MessageView::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        clearTextSelection();
        const auto point = event->position().toPoint();
        const auto index = indexAt(point);
        const auto *rows = dynamic_cast<const MessageRows *>(itemDelegate());
        if (rows && index.isValid() && selectionMode() == QAbstractItemView::SingleSelection) {
            const auto offset = rows->textPosition(index, visualRect(index), point, true);
            if (offset >= 0) {
                textIndex = index;
                anchor = cursor = offset;
                dragging = true;
            }
        }
    }
    QListWidget::mousePressEvent(event);
}

inline void MessageView::mouseMoveEvent(QMouseEvent *event)
{
    if (dragging && textIndex.isValid()) {
        const auto *rows = static_cast<const MessageRows *>(itemDelegate());
        cursor = rows->textPosition(textIndex, visualRect(textIndex), event->position().toPoint(), false);
        viewport()->update();
        return;
    }
    QListWidget::mouseMoveEvent(event);
}

inline void MessageView::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && dragging) {
        dragging = false;
        if (textIndex.isValid() && anchor != cursor) return;
        clearTextSelection();
    }
    QListWidget::mouseReleaseEvent(event);
}

}
