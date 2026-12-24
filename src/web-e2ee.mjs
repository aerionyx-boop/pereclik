import sodium from "/sodium.mjs";

const byId = id => document.getElementById(id);
function interfaceIcon(name) {
    const namespace = "http://www.w3.org/2000/svg";
    const graphic = document.createElementNS(namespace, "svg");
    const shape = document.createElementNS(namespace, "use");
    graphic.setAttribute("class", "icon");
    graphic.setAttribute("aria-hidden", "true");
    shape.setAttribute("href", "#icon-" + name);
    graphic.append(shape);
    return graphic;
}

const stream = byId("web-messages");
const contacts = byId("contacts");
const peer = Number(stream?.dataset.peer ?? 0);
const peerName = stream?.dataset.name ?? "";
const status = byId("web-status");
const draft = byId("draft");
const send = byId("web-send");
const composer = byId("composer");
const dialog = byId("key-dialog");
const search = byId("chat-search");
const messageMenu = byId("message-menu");
const removeMessage = byId("remove-message");
const dialogSearch = byId("dialog-search");
const dialogMenu = byId("dialog-menu");
const taskDialog = byId("message-task");
const taskText = byId("message-task-text");
const taskPeer = byId("message-task-peer");
const selection = new Set();
const readableMessages = new WeakMap();
const sections = {
    chats: {title: "Чаты", empty: "Переписок пока нет.", includes: row => !row.archived && row.created},
    unread: {title: "Новые", empty: "Непрочитанных сообщений нет.", includes: row => !row.archived && row.unread},
    contacts: {title: "Контакты", empty: "Добавь собеседника через меню диалога.", includes: row => row.contact},
    archive: {title: "Архив", empty: "В архиве пока пусто.", includes: row => row.archived},
    queue: {title: "В очереди", empty: "Очередь пуста.", includes: row => row.pending ?? row.queued}
};
const variants = () => sodium.base64_variants.URLSAFE_NO_PADDING;
const encode = bytes => sodium.to_base64(bytes, variants());
const decode = value => sodium.from_base64(value, variants());
const frame = (from, to, id) => `Linea E2E v1\n${from}\n${to}\n${id}\n`;
let self, db, own, pinned, advertised;
let busy = false, working = false, sending = false, latest = "", latestContacts = "", retry;
let before = 0;
let searchRun = 0, searchingEarlier = false, searchNotice = "";
let contactRows = [], section = "chats", menuMessage, readThrough = 0;
let menuText = "", menuExcerpt = "", replyPrefix = "", pinnedRow = {}, selecting = false;
let task, forwardRetry;

async function api(path, data) {
    const options = {credentials: "same-origin", cache: "no-store", redirect: "error"};
    if (data !== undefined) {
        options.method = "POST";
        options.headers = {"Content-Type": "application/json", "X-Local-Chat": "1"};
        options.body = JSON.stringify(data);
    }
    const response = await fetch("/api/" + path, options);
    const result = await response.json();
    if (!response.ok) throw Object.assign(new Error(result.error ?? "Ошибка запроса."), {status: response.status});
    return result;
}

function storage() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open("linea-crypto-v1", 1);
        request.onupgradeneeded = () => request.result.createObjectStore("records");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

function record(name, operation, value) {
    return new Promise((resolve, reject) => {
        const tx = db.transaction("records", operation === "get" ? "readonly" : "readwrite");
        const table = tx.objectStore("records");
        const key = `${self.id}/${self.name}/${name}`;
        const request = operation === "get" ? table.get(key) : table[operation](value, key);
        tx.oncomplete = () => resolve(request.result);
        tx.onabort = () => reject(request.error ?? tx.error);
    });
}

async function storeKey(secret, operation) {
    const publicKey = encode(sodium.crypto_scalarmult_base(secret));
    // В IndexedDB лежат зашифрованный ключ устройства и неэкспортируемый ключ AES-GCM.
    const wrap = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const box = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, wrap, secret);
    await record("device", operation, { publicKey, wrap, nonce, box });
}

async function loadKey(recorded) {
    const secret = new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: recorded.nonce }, recorded.wrap, recorded.box));
    const pub = encode(sodium.crypto_scalarmult_base(secret));
    if (pub !== recorded.publicKey) {
        sodium.memzero(secret);
        throw new Error("Локальный ключ повреждён.");
    }
    return { secret, pub };
}

async function prepare() {
    const remote = (await api("keys/self")).public_key;
    let saved = await record("device", "get");
    if (!saved && remote) return;
    if (!saved) {
        const fresh = sodium.crypto_box_keypair();
        try { await storeKey(fresh.privateKey, "add"); }
        catch (error) { if (error.name !== "ConstraintError") throw error; }
        finally { sodium.memzero(fresh.privateKey); }
        saved = await record("device", "get");
    }
    const candidate = await loadKey(saved);
    if (remote && remote !== candidate.pub) {
        sodium.memzero(candidate.secret);
        return;
    }
    try {
        if (!remote) await api("keys", {public_key: candidate.pub});
        own = candidate;
    } catch (error) {
        sodium.memzero(candidate.secret);
        throw error;
    }
}

async function trustedPeer(id, advertisedKey) {
    const key = `peer/${id}`;
    let trusted = await record(key, "get");
    // TOFU: записываем первый ключ, а следующий ответ сервера сохранённый ключ не заменяет.
    if (own && !trusted && advertisedKey && decode(advertisedKey).length === 32) {
        try { await record(key, "add", {key: advertisedKey, verified: false}); }
        catch (error) { if (error.name !== "ConstraintError") throw error; }
        trusted = await record(key, "get");
    }
    return trusted;
}

function seal(text, id, recipient, publicKey) {
    const nonce = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
    const body = sodium.from_string(frame(self.id, recipient, id) + text);
    try {
        const ciphertext = sodium.crypto_box_easy(body, nonce, decode(publicKey), own.secret);
        return "e2e1." + encode(new Uint8Array([...nonce, ...ciphertext]));
    } finally { sodium.memzero(body); }
}

function unseal(body, publicKey, expected) {
    if (!body.startsWith("e2e1.")) return "";
    let payload;
    try {
        const packet = decode(body.slice(5));
        payload = sodium.crypto_box_open_easy(packet.slice(24), packet.slice(0, 24), decode(publicKey), own.secret);
        const content = sodium.to_string(payload);
        return content.startsWith(expected) ? content.slice(expected.length) : "";
    } catch {
        return "";
    } finally { if (payload) sodium.memzero(payload); }
}

function messageText(row) {
    if (row.queued) {
        const expected = frame(self.id, row.peer, "outbox/" + row.client_id);
        return own ? unseal(row.body, own.pub, expected) : "";
    }
    if (!row.encrypted) return row.body;
    if (!own || !pinned) return "";
    if (row.sender !== self.id && row.sender !== peer)
        return "";
    const expected = frame(row.sender, row.sender === self.id ? peer : self.id, row.client_id);
    return unseal(row.body, pinned.key, expected);
}

function splitReply(text) {
    const header = /^(?:Ответ для |Цитата от )(@[^\s]{1,24})\n/.exec(text);
    if (!header) return {body: text, prefix: ""};
    const divider = text.indexOf("\n\n", header[0].length);
    if (divider < 0) return {body: text, prefix: ""};
    const lines = text.slice(header[0].length, divider).split("\n");
    if (lines.some(line => !line.startsWith("> "))) return {body: text, prefix: ""};
    const excerpt = lines.map(line => line.slice(2)).join("\n");
    if (!excerpt.trim()) return {body: text, prefix: ""};
    return {author: header[1], excerpt, body: text.slice(divider + 2), prefix: text.slice(0, divider + 2)};
}

function filterMessages() {
    const query = search.value.trim().toLocaleLowerCase("ru");
    let matches = 0;
    for (const day of stream.querySelectorAll(".message-day")) {
        let visible = false;
        for (const item of day.querySelectorAll(".bubble")) {
            item.hidden = !!query && !readableMessages.get(item)?.toLocaleLowerCase("ru").includes(query);
            if (!item.hidden) {
                visible = true;
                matches++;
            }
        }
        day.hidden = !visible;
    }
    const earlier = byId("earlier-page");
    if (earlier) {
        earlier.textContent = query ? "Искать раньше" : "Более ранние сообщения";
        earlier.disabled = searchingEarlier;
    }
    const feedback = byId("search-status");
    feedback.hidden = !query;
    if (searchingEarlier)
        feedback.textContent = "Ищу в более ранних сообщениях…";
    else if (searchNotice)
        feedback.textContent = searchNotice;
    else if (matches)
        feedback.textContent = "Совпадений на странице: " + matches;
    else
        feedback.textContent = "На этой странице совпадений нет.";
}

function cancelEarlierSearch() {
    searchRun++;
    searchingEarlier = false;
    searchNotice = "";
    filterMessages();
}

async function findEarlier(cursor, query) {
    const run = ++searchRun;
    searchingEarlier = true;
    searchNotice = "";
    filterMessages();
    try {
        while (cursor > 0) {
            const rows = await api("messages?peer=" + peer + "&before=" + cursor);
            if (run !== searchRun) return;
            if (rows.some(row => messageText(row).toLocaleLowerCase("ru").includes(query))) {
                before = cursor;
                render(rows, []);
                return;
            }
            const next = rows[0]?.id;
            if (rows.length !== 200 || !next || next >= cursor) break;
            cursor = next;
        }
        searchNotice = "В более ранних сообщениях совпадений нет.";
    } catch (error) {
        if (run === searchRun) searchNotice = error.message || "Не удалось загрузить переписку.";
    } finally {
        if (run === searchRun) {
            searchingEarlier = false;
            filterMessages();
        }
    }
}

function messageId(row) {
    return row.queued ? "q" + row.client_id : "m" + row.id;
}

function showMessageMenu(row, text, excerpt, x, y) {
    menuMessage = row;
    menuText = text;
    menuExcerpt = excerpt;
    byId("copy-message").hidden = !text;
    byId("copy-message").querySelector("span").textContent = excerpt ? "Копировать выделенное" : "Копировать";
    byId("quote-message").hidden = !excerpt;
    for (const action of ["reply", "translate", "forward"])
        byId(action + "-message").hidden = !text;
    byId("edit-message").hidden = !text || row.sender !== self.id || !row.id || !row.encrypted;
    byId("pin-message").hidden = !row.id;
    byId("pin-message").querySelector("span").textContent = pinnedRow.id === row.id ? "Открепить" : "Закрепить";
    const date = byId("edit-date");
    date.hidden = !row.edited;
    if (row.edited) date.textContent = "Изменено " + new Date(row.edited).toLocaleString("ru");
    removeMessage.hidden = row.sender !== self.id;
    removeMessage.querySelector("span").textContent = row.queued ? "Отменить отправку" : "Удалить у всех";
    if (!messageMenu.open) messageMenu.showModal();
    messageMenu.style.left = Math.max(8, Math.min(x, innerWidth - messageMenu.offsetWidth - 8)) + "px";
    messageMenu.style.top = Math.max(8, Math.min(y, innerHeight - messageMenu.offsetHeight - 8)) + "px";
}

messageMenu?.addEventListener("click", event => {
    if (event.target === messageMenu) messageMenu.close();
});

function updatePin(row) {
    pinnedRow = row;
    byId("pin-bar").hidden = !row.id;
    if (row.id) {
        const snippet = messageText(row).trim().replace(/\s+/g, " ").slice(0, 100);
        byId("pin-text").textContent = "Закреплено · " + (snippet || "Зашифрованное сообщение");
    }
}

function updateSelection() {
    byId("selection-bar").hidden = !selecting;
    byId("copy-selection").disabled = !selection.size;
    stream.classList.toggle("selecting", selecting);
    for (const item of stream.querySelectorAll(".bubble"))
        item.classList.toggle("selected-message", selection.has(item.dataset.messageId));
}

function displayedMessage(row, body) {
    if (!row.encrypted && !row.queued)
        return "[Старая история] " + body;
    if (body)
        return body;
    if (row.queued)
        return "Зашифрованное сообщение в очереди";
    if (own && pinned)
        return "Сообщение не прошло проверку";
    return "Зашифрованное сообщение";
}

function render(rows, queued) {
    const goBottom = !stream.hasChildNodes() || stream.scrollHeight - stream.scrollTop - stream.clientHeight < 80;
    const entries = document.createDocumentFragment();
    let currentDay = "", group;
    function pageButton(label, cursor) {
        const button = document.createElement("button");
        button.className = "quiet timeline-link";
        button.textContent = label;
        if (cursor) button.id = "earlier-page";
        button.addEventListener("click", () => {
            const query = search.value.trim().toLocaleLowerCase("ru");
            if (cursor && query) {
                void findEarlier(cursor, query);
                return;
            }
            cancelEarlierSearch();
            before = cursor;
            void poll();
        });
        entries.append(button);
    }
    if (before) pageButton("К последним сообщениям", 0);
    if (rows.length === 200) pageButton("Более ранние сообщения", rows[0].id);
    for (const row of [...rows, ...queued]) {
        const date = new Date(row.created * 1000);
        const day = date.toLocaleDateString("ru", { dateStyle: "long" });
        if (day !== currentDay) {
            group = document.createElement("section");
            group.className = "message-day";
            const title = document.createElement("h3");
            title.className = "day-label";
            title.textContent = day;
            group.append(title);
            entries.append(group);
            currentDay = day;
        }
        const item = document.createElement("article");
        item.className = row.sender === self.id ? "bubble mine" : "bubble";
        item.dataset.messageId = messageId(row);
        const text = document.createElement("p");
        const readable = messageText(row);
        const reply = splitReply(readable);
        readableMessages.set(item, readable);
        item.classList.toggle("readable", !!readable);
        if (reply.author) {
            const quote = document.createElement("blockquote");
            quote.className = "reply-preview";
            const author = document.createElement("strong");
            author.textContent = reply.author;
            const excerpt = document.createElement("span");
            excerpt.textContent = reply.excerpt;
            quote.append(author, excerpt);
            item.append(quote);
        }
        text.textContent = displayedMessage(row, reply.body);
        const meta = document.createElement("div");
        meta.className = "message-meta";
        const time = document.createElement("time");
        time.textContent = row.queued ? "Ожидает отправки" : date.toLocaleTimeString("ru", {hour: "2-digit", minute: "2-digit"});
        if (row.edited) time.textContent += " · изменено";
        meta.append(time);
        if (row.sender === self.id && !row.queued) {
            const delivery = document.createElement("span");
            const label = row.read ? "Прочитано" : "Отправлено";
            delivery.className = "delivery";
            delivery.setAttribute("role", "img");
            delivery.setAttribute("aria-label", label);
            delivery.title = label;
            delivery.append(interfaceIcon(row.read ? "read" : "check"));
            meta.append(delivery);
        }
        if (row.id || readable || row.sender === self.id) {
            const act = event => {
                if (selecting) {
                    if (selection.has(item.dataset.messageId)) selection.delete(item.dataset.messageId);
                    else selection.add(item.dataset.messageId);
                    updateSelection();
                    return;
                }
                const selected = window.getSelection();
                const excerpt = readable && selected && text.contains(selected.anchorNode) && text.contains(selected.focusNode)
                    ? selected.toString().trim() : "";
                const anchor = actions.getBoundingClientRect();
                showMessageMenu(row, readable, excerpt,
                    event.detail || event.type === "contextmenu" ? event.clientX : anchor.left,
                    event.detail || event.type === "contextmenu" ? event.clientY : anchor.bottom);
            };
            const actions = document.createElement("button");
            actions.type = "button";
            actions.className = "message-action";
            actions.append(interfaceIcon("more"));
            actions.setAttribute("aria-label", "Действия с сообщением");
            item.addEventListener("click", event => {
                if (actions.contains(event.target) || !window.getSelection()?.toString()) act(event);
            });
            item.addEventListener("contextmenu", event => {
                event.preventDefault();
                act(event);
            });
            meta.append(actions);
        }
        item.append(text, meta);
        group.append(item);
    }
    if (!rows.length && !queued.length) {
        const empty = document.createElement("p");
        empty.className = "empty";
        empty.textContent = "В диалоге пока нет сообщений.";
        entries.append(empty);
    }
    stream.replaceChildren(entries);
    filterMessages();
    updateSelection();
    if (goBottom) stream.scrollTop = stream.scrollHeight;
}

function contactPreview(row) {
    if (row.queued)
        return "Ожидает отправки";
    if (row.encrypted)
        return "Зашифрованное сообщение";
    if (row.created)
        return row.body.trim().replace(/\s+/g, " ").slice(0, 90);
    return "Сохранённый контакт";
}

function renderContacts(rows) {
    contactRows = rows;
    const filter = dialogSearch.value.trim().replace(/^@/, "").toLocaleLowerCase("ru");
    const snapshot = JSON.stringify([section, filter, rows]);
    if (snapshot === latestContacts) return;
    latestContacts = snapshot;
    const view = sections[section];
    byId("section-title").textContent = view.title;
    let total = 0;
    for (const row of rows)
        if (!row.archived) total += row.unread ?? 0;
    const unreadTotal = byId("unread-total");
    unreadTotal.textContent = total > 99 ? "99+" : total;
    unreadTotal.hidden = !total;
    const active = rows.find(row => row.id === peer);
    readThrough = Math.max(readThrough, active?.read_through ?? 0);
    const entries = document.createDocumentFragment();
    for (const row of rows) {
        if (!view.includes(row) || !row.name.toLocaleLowerCase("ru").includes(filter)) continue;
        const item = document.createElement("a");
        item.href = "/?peer=" + row.id;
        item.className = "contact";
        item.setAttribute("aria-current", String(row.id === peer));
        const avatar = document.createElement("span");
        avatar.className = "avatar";
        avatar.dataset.tone = String(row.id % 5);
        avatar.setAttribute("aria-hidden", "true");
        avatar.textContent = row.name.slice(0, 1).toUpperCase();
        const summary = document.createElement("span");
        summary.className = "contact-summary";
        const name = document.createElement("strong"), preview = document.createElement("small");
        name.textContent = row.name;
        const senderLabel = row.sender === self.id ? "Ты: " : "";
        preview.textContent = senderLabel + contactPreview(row);
        const info = document.createElement("span");
        info.className = "contact-info";
        if (row.created) {
            const time = document.createElement("time");
            time.textContent = new Date(row.created * 1000).toLocaleTimeString("ru", {hour: "2-digit", minute: "2-digit"});
            info.append(time);
        }
        if (row.unread) {
            const badge = document.createElement("span");
            badge.className = "unread-count";
            badge.textContent = row.unread > 99 ? "99+" : row.unread;
            badge.setAttribute("aria-label", `Непрочитанные сообщения: ${row.unread}`);
            info.append(badge);
        } else if (row.pinned) {
            const pin = document.createElement("span");
            pin.className = "contact-pin";
            pin.title = "Закреплённый чат";
            pin.setAttribute("aria-label", "Закреплённый чат");
            pin.append(interfaceIcon("pin"));
            info.append(pin);
        }
        summary.append(name, preview);
        item.append(avatar, summary, info);
        entries.append(item);
    }
    if (!entries.childNodes.length) {
        const empty = document.createElement("p");
        empty.className = "empty";
        empty.textContent = filter ? "Диалоги не найдены." : view.empty;
        entries.append(empty);
    }
    contacts.replaceChildren(entries);
}

async function markRead(rows) {
    if (before || document.hidden || !document.hasFocus() || search.value.trim()) return;
    const incoming = rows.findLast(row => row.sender === peer);
    if (!incoming || incoming.id <= readThrough || (incoming.encrypted && (!own || !pinned))) return;
    await api("dialogs", {peer, action: "read", value: incoming.id});
    readThrough = incoming.id;
}

function updateSendButton() {
    const hasText = !!draft.value.trim();
    const allowed = own && pinned && pinned.key === advertised;
    send.disabled = !hasText || sending || !own || !(allowed || (advertised === "" && !pinned));
    send.title = hasText ? "Отправить" : "Запись голоса пока недоступна";
    send.setAttribute("aria-label", send.title);
    send.querySelector(".send-icon").hidden = !hasText;
    send.querySelector(".mic-icon").hidden = hasText;
}

function updateDraft() {
    draft.style.height = "auto";
    draft.style.height = Math.min(draft.scrollHeight, 128) + "px";
    updateSendButton();
}

draft?.addEventListener("input", updateDraft);
draft?.addEventListener("keydown", event => {
    if (event.key !== "Enter" || event.shiftKey || event.ctrlKey || event.altKey
        || event.metaKey || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    if (!event.repeat && !send.disabled) composer.requestSubmit(send);
});

function controls(error = "") {
    if (!stream) {
        status.textContent = error;
        status.hidden = !error;
        return;
    }
    const allowed = own && pinned && pinned.key === advertised;
    draft.readOnly = sending;
    byId("open-emoji").disabled = sending;
    updateSendButton();
    const verify = byId("verify-key");
    verify.disabled = !allowed;
    verify.textContent = allowed && pinned.verified ? "Отпечаток сверен" : "Сверить отпечаток";
    byId("export-key").disabled = !own;
    let statusText = error;
    if (!statusText) {
        if (!own)
            statusText = "Импортируй копию ключа через «Настройки шифрования».";
        else if (!advertised)
            statusText = "Если ключа ещё нет, сообщение будет отправлено автоматически, когда он появится.";
        else if (!allowed)
            statusText = "Ключ собеседника изменился. Отправка заблокирована.";
    }
    status.textContent = statusText;
    status.hidden = !status.textContent;
}

async function deliverOutbox(queued) {
    let updated = false;
    for (const row of queued) {
        if (!row.public_key) continue;
        const trusted = await trustedPeer(row.peer, row.public_key);
        if (trusted?.key !== row.public_key) continue;
        // Когда ключ получателя появился, открываем очередь своим ключом и шифруем заново.
        const expected = frame(self.id, row.peer, "outbox/" + row.client_id);
        const text = unseal(row.body, own.pub, expected);
        if (!text) continue;
        const body = seal(text, row.client_id, row.peer, trusted.key);
        try {
            await api("messages", {peer: row.peer, client_id: row.client_id, body, queued: 1});
        } catch (error) {
            if (error.status !== 409) throw error;
        }
        updated = true;
    }
    if (updated)
        return api("outbox");
    return queued;
}

async function poll() {
    if (busy || working || !self || !db) return;
    busy = true;
    try {
        if (stream) {
            const query = new URLSearchParams({peer, name: peerName});
            const publicKey = (await api("keys?" + query)).public_key;
            pinned = await trustedPeer(peer, publicKey);
            advertised = publicKey;
            controls();
        }
        let queued = await api("outbox");
        if (own)
            queued = await deliverOutbox(queued);
        renderContacts(await api("contacts"));
        if (stream) {
            const cursor = before;
            const rows = await api("messages?peer=" + peer + "&before=" + cursor);
            if (cursor !== before) return;
            const waiting = cursor ? [] : queued.filter(row => row.peer === peer).map(row => ({...row, queued: true, sender: self.id}));
            const snapshot = JSON.stringify([own?.pub, pinned?.key, cursor, rows, waiting]);
            const selected = window.getSelection();
            if (snapshot !== latest && !(selected?.toString() && stream.contains(selected.anchorNode))) {
                render(rows, waiting);
                latest = snapshot;
            }
            await markRead(rows);
            updatePin(await api("messages/pin?peer=" + peer));
        }
        controls();
    } catch (error) {
        advertised = undefined;
        controls(error.message || "Не удалось загрузить чат.");
    } finally {
        busy = false;
    }
}

composer?.addEventListener("submit", async event => {
    event.preventDefault();
    if (send.disabled || !draft.value.trim()
        || (advertised === "" ? !!pinned : !advertised || pinned?.key !== advertised)) return;
    draft.focus({preventScroll: true});
    const content = replyPrefix + draft.value;
    if (new TextEncoder().encode(content).length > 4096) {
        controls("Сообщение слишком длинное — до 4096 байт.");
        return;
    }
    sending = true;
    controls();
    try {
        if (retry?.text !== content) {
            const id = crypto.randomUUID();
            const queued = !advertised;
            const body = queued ? seal(content, "outbox/" + id, peer, own.pub) : seal(content, id, peer, pinned.key);
            retry = {text: content, id, body, queued};
        }
        await api(retry.queued ? "outbox" : "messages", {peer, client_id: retry.id, body: retry.body});
        draft.value = "";
        updateDraft();
        cancelReply();
        retry = null;
        cancelEarlierSearch();
        before = 0;
        controls();
        void poll();
    } catch (error) {
        controls(error.message);
    } finally {
        sending = false;
        draft.readOnly = false;
        byId("open-emoji").disabled = false;
        updateSendButton();
    }
});

byId("search-chat")?.addEventListener("click", event => {
    search.hidden = !search.hidden;
    event.currentTarget.setAttribute("aria-expanded", String(!search.hidden));
    if (search.hidden) {
        search.value = "";
        cancelEarlierSearch();
    } else search.focus();
});
search?.addEventListener("input", cancelEarlierSearch);

byId("dialog-actions")?.addEventListener("click", () => {
    if (!self) return;
    const row = contactRows.find(contact => contact.id === peer) ?? {};
    const labels = {
        contact: row.contact ? "Удалить из контактов" : "Добавить в контакты",
        pin: row.pinned ? "Открепить чат" : "Закрепить чат",
        archive: row.archived ? "Вернуть из архива" : "В архив"
    };
    for (const button of dialogMenu.querySelectorAll("[data-dialog-action]")) {
        const action = button.dataset.dialogAction;
        button.textContent = labels[action];
        button.hidden = action !== "contact" && !row.created && !row.contact;
        const field = {contact: "contact", pin: "pinned", archive: "archived"}[action];
        button.onclick = async () => {
            dialogMenu.close();
            try {
                await api("dialogs", {peer, action, value: row[field] ? 0 : 1});
                void poll();
            } catch (error) { controls(error.message); }
        };
    }
    dialogMenu.showModal();
});

byId("copy-message")?.addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText(menuExcerpt || menuText);
        messageMenu.close();
    } catch { controls("Не удалось скопировать сообщение."); }
});

function messageAuthor(row) {
    return "@" + (row.sender === self.id ? self.name : peerName);
}

function beginReply(row, text, quote) {
    let excerpt = text.trim().replace(/\r\n?/g, "\n");
    if (!excerpt) return;
    if (!quote && excerpt.length > 160) {
        const limit = /[\ud800-\udbff]/.test(excerpt[159]) ? 159 : 160;
        excerpt = excerpt.slice(0, limit).trimEnd() + "…";
    }
    const author = messageAuthor(row);
    const heading = (quote ? "Цитата от " : "Ответ для ") + author;
    replyPrefix = heading + "\n> " + excerpt.split("\n").join("\n> ") + "\n\n";
    byId("reply-author").textContent = author;
    byId("reply-text").textContent = excerpt;
    byId("reply-bar").hidden = false;
    window.getSelection()?.removeAllRanges();
    draft.focus();
}

function cancelReply() {
    replyPrefix = "";
    byId("reply-bar").hidden = true;
}

function taskError(text = "") {
    const status = byId("message-task-error");
    status.textContent = text;
    status.hidden = !text;
}

function openMessageTask(action) {
    task = {action, row: menuMessage, text: menuText};
    forwardRetry = undefined;
    messageMenu.close();
    const forward = action === "forward";
    byId("message-task-title").textContent = forward ? "Переслать" : "Изменить сообщение";
    byId("message-task-text-label").hidden = forward;
    byId("message-task-peer-label").hidden = !forward;
    taskText.required = !forward;
    taskPeer.required = forward;
    taskText.value = splitReply(menuText).body;
    taskPeer.value = "";
    const submit = byId("message-task-submit");
    submit.textContent = forward ? "Переслать" : "Сохранить";
    submit.disabled = false;
    if (forward) {
        byId("message-recipients").replaceChildren(...contactRows.map(row => {
            const option = document.createElement("option");
            option.value = row.name;
            return option;
        }));
    }
    taskError();
    taskDialog.showModal();
    (forward ? taskPeer : taskText).focus();
}

byId("reply-message")?.addEventListener("click", () => {
    messageMenu.close();
    beginReply(menuMessage, menuExcerpt || splitReply(menuText).body, !!menuExcerpt);
});
byId("quote-message")?.addEventListener("click", () => {
    messageMenu.close();
    if (menuExcerpt) beginReply(menuMessage, menuExcerpt, true);
});
byId("cancel-reply")?.addEventListener("click", cancelReply);
for (const action of ["edit", "forward"])
    byId(action + "-message")?.addEventListener("click", () => openMessageTask(action));
byId("cancel-message-task")?.addEventListener("click", () => taskDialog.close());
byId("message-task-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const {action, row, text} = task;
    const changed = taskText.value;
    const submit = byId("message-task-submit");
    submit.disabled = true;
    taskError();
    try {
        const original = splitReply(text);
        if (action === "edit" && changed !== original.body) {
            if (!own || !advertised || pinned?.key !== advertised)
                throw new Error("Ключ собеседника ещё не готов.");
            const content = original.prefix + changed;
            if (!changed.trim() || new TextEncoder().encode(content).length > 4096)
                throw new Error("Введи сообщение длиной до 4096 байт.");
            const body = seal(content, row.client_id, peer, pinned.key);
            await api("messages/edit", {peer, id: row.id, client_id: row.client_id, edited: row.edited ?? 0, body});
        } else if (action === "forward") {
            if (!own) throw new Error("Ключ шифрования ещё не готов.");
            const name = taskPeer.value.trim();
            if (!forwardRetry || forwardRetry.name !== name) {
                const content = "Переслано от " + messageAuthor(row) + "\n" + text;
                if (new TextEncoder().encode(content).length > 4096)
                    throw new Error("Пересылаемое сообщение длиннее 4096 байт. Используй фрагмент цитаты.");
                const recipient = await api("people/find", {name});
                const publicKey = (await api("keys?" + new URLSearchParams({peer: recipient.id, name: recipient.name}))).public_key;
                const trust = await trustedPeer(recipient.id, publicKey);
                if (publicKey ? trust?.key !== publicKey : !!trust)
                    throw new Error("Ключ собеседника изменился. Открой его чат и проверь ключ.");
                const id = crypto.randomUUID();
                const body = publicKey ? seal(content, id, recipient.id, trust.key) :
                    seal(content, "outbox/" + id, recipient.id, own.pub);
                forwardRetry = {name, route: publicKey ? "messages" : "outbox", data: {peer: recipient.id, client_id: id, body}};
            }
            await api(forwardRetry.route, forwardRetry.data);
        }
        taskDialog.close();
        void poll();
    } catch (error) {
        taskError(error.message || "Не удалось выполнить действие.");
    } finally {
        submit.disabled = false;
    }
});

byId("translate-message")?.addEventListener("click", async () => {
    if (!confirm("Скопировать текст и открыть Google Переводчик? Вставь текст в переводчик вручную.")) return;
    const text = menuExcerpt || menuText;
    messageMenu.close();
    const copied = navigator.clipboard?.writeText(text);
    window.open("https://translate.google.com/", "_blank", "noopener,noreferrer");
    try {
        if (!copied) throw new Error();
        await copied;
    } catch { controls("Не удалось скопировать текст для перевода."); }
});

async function setPin(id) {
    try {
        updatePin(await api("messages/pin", {peer, id, action: pinnedRow.id === id ? "clear" : "set"}));
    } catch (error) { controls(error.message); }
}

byId("pin-message")?.addEventListener("click", () => {
    messageMenu.close();
    void setPin(menuMessage.id);
});
byId("unpin-message")?.addEventListener("click", () => void setPin(pinnedRow.id));

function finishSelection() {
    selecting = false;
    selection.clear();
    updateSelection();
}

byId("select-message")?.addEventListener("click", () => {
    messageMenu.close();
    selecting = true;
    selection.add(messageId(menuMessage));
    updateSelection();
});
byId("finish-selection")?.addEventListener("click", finishSelection);
byId("copy-selection")?.addEventListener("click", async () => {
    const matches = [...stream.querySelectorAll(".selected-message.readable:not([hidden]) p")];
    if (!matches.length) return;
    try {
        await navigator.clipboard.writeText(matches.map(item => item.textContent).join("\n\n"));
        finishSelection();
    } catch { controls("Не удалось скопировать сообщения."); }
});

removeMessage?.addEventListener("click", async () => {
    const row = menuMessage;
    messageMenu.close();
    if (!confirm(row.queued ? "Отменить отправку сообщения?" : "Удалить сообщение у обоих участников?")) return;
    try {
        if (row.queued) await api("outbox/cancel", {client_id: row.client_id});
        else await api("messages/delete", {id: row.id});
        void poll();
    } catch (error) { controls(error.message); }
});

const emojiDialog = byId("emoji-dialog");
byId("open-emoji")?.addEventListener("click", () => emojiDialog.showModal());
if (emojiDialog) {
    for (const emoji of ["🙂", "😂", "❤️", "👍", "🎉"]) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "quiet";
        button.textContent = emoji;
        button.addEventListener("click", () => {
            const start = draft.selectionStart, end = draft.selectionEnd;
            if (draft.value.length - (end - start) + emoji.length <= draft.maxLength)
                draft.setRangeText(emoji, start, end, "end");
            updateDraft();
            emojiDialog.close();
            draft.focus();
        });
        byId("emoji-list").append(button);
    }
}

function openDialog(mode) {
    const field = byId("key-input");
    byId("key-file").hidden = mode !== "import";
    byId("key-file").required = mode === "import";
    byId("key-file").value = "";
    field.value = "";
    field.type = mode === "verify" ? "text" : "password";
    byId("key-field-label").firstChild.textContent = mode === "verify" ? "Отпечаток собеседника" : "Локальная фраза";
    byId("key-title").textContent = {import: "Импорт ключа", export: "Копия ключа", verify: "Сверка отпечатка"}[mode];
    let explanation;
    if (mode === "verify")
        explanation = "Твой отпечаток: " + fingerprint(own.pub) + ". Попроси собеседника показать его отпечаток вне «Переклика».";
    else if (mode === "import")
        explanation = "Выбери зашифрованный файл ключа и введи его фразу.";
    else
        explanation = "Задай отдельную фразу от 12 символов. Она понадобится при импорте копии.";
    byId("key-explanation").textContent = explanation;
    dialog.dataset.mode = mode;
    dialog.returnValue = "";
    dialog.showModal();
}

function fingerprint(publicKey) {
    return sodium.to_hex(sodium.crypto_hash_sha256(decode(publicKey))).match(/../g).join(":").toUpperCase();
}

const keyMagic = "LINEA-KEY-1\n";
function derive(phrase, salt) {
    return sodium.crypto_pwhash(32, phrase, salt, 2, 64 * 1024 * 1024, sodium.crypto_pwhash_ALG_ARGON2ID13);
}

async function importKey(file, phrase) {
    if (!file || file.size !== 100) throw new Error("Выбери зашифрованный файл ключа «Переклика».");
    const data = new Uint8Array(await file.arrayBuffer());
    if (new TextDecoder().decode(data.slice(0, 12)) !== keyMagic) throw new Error("Формат ключа не поддерживается.");
    const wrap = derive(phrase, data.slice(12, 28));
    let secret;
    try {
        secret = sodium.crypto_secretbox_open_easy(data.slice(52), data.slice(28, 52), wrap);
        const pub = encode(sodium.crypto_scalarmult_base(secret));
        if ((await api("keys/self")).public_key !== pub) throw new Error("Ключ принадлежит другому аккаунту.");
        await storeKey(secret, "put");
        if (own) sodium.memzero(own.secret);
        own = {pub, secret};
        secret = null;
    } finally {
        if (secret) sodium.memzero(secret);
        sodium.memzero(wrap);
    }
}

function exportKey(phrase) {
    const salt = sodium.randombytes_buf(16), nonce = sodium.randombytes_buf(24), wrap = derive(phrase, salt);
    try {
        const data = sodium.crypto_secretbox_easy(own.secret, nonce, wrap);
        const url = URL.createObjectURL(new Blob([sodium.from_string(keyMagic), salt, nonce, data]));
        const link = document.createElement("a");
        link.href = url;
        link.download = "pereklik-encrypted.key";
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    } finally { sodium.memzero(wrap); }
}

for (const mode of ["import", "export", "verify"])
    byId(mode + "-key")?.addEventListener("click", () => { if (self && db && !working) openDialog(mode); });
byId("cancel-key")?.addEventListener("click", () => dialog.close());
dialog?.addEventListener("close", async () => {
    const field = byId("key-input"), phrase = field.value;
    field.value = "";
    if (dialog.returnValue !== "ok") return;
    working = true;
    try {
        if (dialog.dataset.mode === "verify") {
            if (!pinned || pinned.key !== advertised ||
                phrase.trim().replaceAll(":", "").toUpperCase() !== fingerprint(pinned.key).replaceAll(":", ""))
                throw new Error("Отпечаток не совпал.");
            pinned = {...pinned, verified: true};
            await record(`peer/${peer}`, "put", pinned);
        } else {
            if (phrase.length < 12 || phrase.length > 256) throw new Error("Фраза должна содержать от 12 до 256 символов.");
            if (dialog.dataset.mode === "import") await importKey(byId("key-file").files[0], phrase);
            else exportKey(phrase);
        }
        controls();
    } catch (error) {
        controls(error.message || "Не удалось открыть ключ. Проверь файл и локальную фразу.");
    } finally {
        working = false;
    }
});

try {
    if (!isSecureContext || !crypto.subtle) throw new Error("Открой «Переклик» по HTTPS с доверенным сертификатом.");
    await sodium.ready;
    self = await api("session");
    db = await storage();
    await prepare();
    const menuButtons = document.querySelectorAll("[data-section]");
    const sectionKey = `pereklik-section/${self.id}`;
    const savedSection = sessionStorage.getItem(sectionKey);
    if (Object.hasOwn(sections, savedSection)) section = savedSection;
    for (const button of menuButtons) {
        button.setAttribute("aria-pressed", String(button.dataset.section === section));
        button.addEventListener("click", () => {
            section = button.dataset.section;
            sessionStorage.setItem(sectionKey, section);
            for (const item of menuButtons)
                item.setAttribute("aria-pressed", String(item.dataset.section === section));
            renderContacts(contactRows);
            button.closest("details")?.removeAttribute("open");
        });
    }
    dialogSearch.addEventListener("input", () => renderContacts(contactRows));
    byId("dialog-filter").addEventListener("submit", event => event.preventDefault());
    window.addEventListener("focus", () => void poll());
    await poll();
    setInterval(poll, 3000);
} catch (error) {
    controls(error.message || "Не удалось запустить сквозное шифрование.");
}
