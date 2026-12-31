#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#endif

#include "AgentServer.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QCryptographicHash>
#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonValue>
#include <QtCore/QMetaObject>
#include <QtCore/QTimer>

#include <QtGui/QKeySequence>

#include <QtWidgets/QAbstractButton>
#include <QtWidgets/QAbstractItemView>
#include <QtWidgets/QAbstractSlider>
#include <QtWidgets/QApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QDialog>
#include <QtWidgets/QDialogButtonBox>
#include <QtWidgets/QDoubleSpinBox>
#include <QtWidgets/QGroupBox>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QListWidget>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QMenu>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QPlainTextEdit>
#include <QtWidgets/QProgressBar>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QRadioButton>
#include <QtWidgets/QScrollBar>
#include <QtWidgets/QSpinBox>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QTabBar>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QTextEdit>
#include <QtWidgets/QToolBar>
#include <QtWidgets/QToolButton>
#include <QtWidgets/QTreeWidget>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <chrono>
#include <functional>
#include <vector>

namespace
{
constexpr const char* AgentServiceName = "wininspect-agent";
constexpr const char* AgentServerVersion = "1.0.0";
constexpr int MaxHeaderBytes = 64 * 1024;
constexpr int MaxBodyBytes = 8 * 1024 * 1024;
constexpr int MaxListLimit = 2000;

QString jsonScalarToString(const QJsonValue& value)
{
    if(value.isString())
        return value.toString();
    if(value.isBool())
        return value.toBool() ? QStringLiteral("true") : QStringLiteral("false");
    if(value.isDouble()) {
        double number = value.toDouble();
        if(number == (double)(qint64)number)
            return QString::number((qint64)number);
        return QString::number(number, 'g', 17);
    }
    if(value.isNull() || value.isUndefined())
        return QString();
    if(value.isArray())
        return QString::fromUtf8(QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact));
    if(value.isObject())
        return QString::fromUtf8(QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
    return QString();
}

bool jsonScalarToBool(const QJsonValue& value, bool& result)
{
    if(value.isBool()) {
        result = value.toBool();
        return true;
    }
    if(value.isDouble()) {
        result = value.toDouble() != 0;
        return true;
    }
    if(value.isString()) {
        QString text = value.toString().trimmed().toLower();
        if(text == "true" || text == "1" || text == "yes" || text == "on") {
            result = true;
            return true;
        }
        if(text == "false" || text == "0" || text == "no" || text == "off") {
            result = false;
            return true;
        }
    }
    return false;
}

int intParam(const QJsonObject& params, const QString& key, int fallback, int minimum, int maximum)
{
    QJsonValue value = params.value(key);
    int result = fallback;
    if(value.isDouble())
        result = value.toInt(fallback);
    else if(value.isString()) {
        bool ok = false;
        int parsed = value.toString().toInt(&ok);
        if(ok)
            result = parsed;
    }
    return std::max(minimum, std::min(maximum, result));
}

bool boolParam(const QJsonObject& params, const QString& key, bool fallback)
{
    QJsonValue value = params.value(key);
    bool parsed = false;
    if(jsonScalarToBool(value, parsed))
        return parsed;
    return fallback;
}

QString cleanText(QString text)
{
    text.replace(QStringLiteral("&&"), QStringLiteral("\x1f"));
    text.remove('&');
    text.replace(QChar(0x1f), '&');
    return text;
}

QJsonObject geometryObject(const QPoint& pos, const QSize& size)
{
    QJsonObject result;
    result.insert("x", pos.x());
    result.insert("y", pos.y());
    result.insert("width", size.width());
    result.insert("height", size.height());
    return result;
}

QString nowIsoUtc()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

quint64 fileTimeToUint64(const FILETIME& time)
{
#ifdef Q_OS_WIN
    ULARGE_INTEGER value;
    value.LowPart = time.dwLowDateTime;
    value.HighPart = time.dwHighDateTime;
    return value.QuadPart;
#else
    Q_UNUSED(time);
    return 0;
#endif
}

QString processCreationString()
{
#ifdef Q_OS_WIN
    FILETIME created, exited, kernel, user;
    if(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
        return QString::number(fileTimeToUint64(created));
#endif
    return QString();
}

bool currentProcessElevated()
{
#ifdef Q_OS_WIN
    HANDLE token = nullptr;
    if(!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    TOKEN_ELEVATION elevation = {};
    DWORD length = 0;
    bool elevated = false;
    if(GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &length))
        elevated = elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
#else
    return false;
#endif
}

QString processExecutablePath()
{
#ifdef Q_OS_WIN
    wchar_t buffer[MAX_PATH * 4];
    DWORD length = (DWORD)(sizeof(buffer) / sizeof(buffer[0]));
    if(QueryFullProcessImageNameW(GetCurrentProcess(), 0, buffer, &length))
        return QString::fromWCharArray(buffer, (int)length);
#endif
    return QCoreApplication::applicationFilePath();
}

QString registryDirectory()
{
    QString base = qEnvironmentVariable("LOCALAPPDATA");
    if(base.isEmpty())
        base = QDir::tempPath();
    return QDir(base).filePath(QStringLiteral("x64dbg-wbbified/instances"));
}

QString randomToken()
{
#ifdef Q_OS_WIN
    unsigned char bytes[32] = {};
    if(BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) {
        static const char hex[] = "0123456789abcdef";
        QString token;
        token.reserve((int)sizeof(bytes) * 2);
        for(unsigned char byte : bytes) {
            token.append(QChar(hex[byte >> 4]));
            token.append(QChar(hex[byte & 0x0f]));
        }
        return token;
    }
#endif
    // Fallback (should not run on Windows).
    QString token;
    for(int i = 0; i < 64; ++i)
        token.append(QString::number(qrand() % 16, 16));
    return token;
}

QString currentUserSid()
{
#ifdef Q_OS_WIN
    HANDLE token = nullptr;
    if(!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return QString();
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    QString result;
    if(length > 0 && length <= 64 * 1024) {
        std::vector<unsigned char> buffer(length);
        if(GetTokenInformation(token, TokenUser, buffer.data(), length, &length)) {
            PSID sid = reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;
            LPWSTR text = nullptr;
            if(ConvertSidToStringSidW(sid, &text)) {
                result = QString::fromWCharArray(text);
                LocalFree(text);
            }
        }
    }
    CloseHandle(token);
    return result;
#else
    return QString();
#endif
}

bool hardenRegistryPath(const QString& path, bool directory)
{
#ifdef Q_OS_WIN
    const QString userSid = currentUserSid();
    if(userSid.isEmpty())
        return false;
    const QString sddl = directory
        ? QStringLiteral("D:P(A;OICI;FA;;;%1)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").arg(userSid)
        : QStringLiteral("D:P(A;;FA;;;%1)(A;;FA;;;SY)(A;;FA;;;BA)").arg(userSid);
    std::wstring sddlNative = sddl.toStdWString();
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddlNative.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    bool result = false;
    BOOL present = FALSE;
    PACL dacl = nullptr;
    BOOL defaulted = FALSE;
    if(GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present) {
        std::wstring mutablePath = path.toStdWString();
        result = SetNamedSecurityInfoW(&mutablePath[0], SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
    }
    LocalFree(descriptor);
    return result;
#else
    Q_UNUSED(path);
    Q_UNUSED(directory);
    return false;
#endif
}

bool constantTimeEquals(const QByteArray& a, const QByteArray& b)
{
    if(a.size() != b.size())
        return false;
    unsigned char diff = 0;
    for(int i = 0; i < a.size(); ++i)
        diff |= (unsigned char)a.at(i) ^ (unsigned char)b.at(i);
    return diff == 0;
}

bool sendAll(SOCKET socket, const QByteArray& data)
{
    int sent = 0;
    while(sent < data.size()) {
        int written = send(socket, data.constData() + sent, data.size() - sent, 0);
        if(written <= 0)
            return false;
        sent += written;
    }
    return true;
}

void writeHttpResponse(SOCKET socket, int status, const char* reason, const QByteArray& body, const char* contentType = "application/json; charset=utf-8")
{
    QByteArray header;
    header += "HTTP/1.1 " + QByteArray::number(status) + " " + reason + "\r\n";
    header += "Content-Type: " + QByteArray(contentType) + "\r\n";
    header += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
    header += "Cache-Control: no-store\r\n";
    header += "Connection: close\r\n";
    header += "\r\n";
    sendAll(socket, header + body);
}

QJsonArray jsonArrayFromStrings(const QStringList& strings)
{
    QJsonArray array;
    for(const auto& string : strings)
        array.append(string);
    return array;
}

struct PendingTask
{
    std::function<QJsonObject()> work;
    QJsonObject result;
    bool finished = false;
    std::mutex mutex;
    std::condition_variable condition;
};
}

void AgentServer::start()
{
    if(running_.exchange(true))
        return;
#ifdef Q_OS_WIN
    WSADATA wsaData;
    if(WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        running_ = false;
        return;
    }
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(listener == INVALID_SOCKET) {
        WSACleanup();
        running_ = false;
        return;
    }
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if(bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || listen(listener, SOMAXCONN) != 0) {
        closesocket(listener);
        WSACleanup();
        running_ = false;
        return;
    }
    int addressLength = sizeof(address);
    if(getsockname(listener, reinterpret_cast<sockaddr*>(&address), &addressLength) != 0) {
        closesocket(listener);
        WSACleanup();
        running_ = false;
        return;
    }
    port_ = ntohs(address.sin_port);
    listenSocket_ = (unsigned long long)listener;
#endif

    pid_ = (unsigned long long)QCoreApplication::applicationPid();
    creationTime_ = processCreationString();
    startedAt_ = nowIsoUtc();
    token_ = randomToken();
    writeRegistryFile();

    acceptThread_ = std::thread([this]() { acceptLoop(); });
    acceptThread_.detach();
}

AgentServer& AgentServer::instance()
{
    static AgentServer server;
    return server;
}

AgentServer::~AgentServer()
{
#ifdef Q_OS_WIN
    if(!registryPath_.isEmpty())
        DeleteFileW(reinterpret_cast<const wchar_t*>(registryPath_.utf16()));
#endif
}

void AgentServer::writeRegistryFile()
{
    const QString directory = registryDirectory();
    QDir().mkpath(directory);
    hardenRegistryPath(directory, true);
    registryPath_ = QDir(directory).filePath(QStringLiteral("agent-%1-%2.json").arg(pid_).arg(creationTime_));

    QJsonObject info;
    info.insert("schemaVersion", 1);
    info.insert("service", QString::fromLatin1(AgentServiceName));
    info.insert("version", QString::fromLatin1(AgentServerVersion));
    info.insert("pid", (double)pid_);
    info.insert("creationTime", creationTime_);
    info.insert("port", port_);
    info.insert("token", token_);
    info.insert("architecture",
#ifdef _WIN64
                "x64"
#else
                "x32"
#endif
    );
    info.insert("elevated", currentProcessElevated());
    info.insert("executablePath", processExecutablePath());
    info.insert("applicationDirPath", QCoreApplication::applicationDirPath());
    info.insert("startedAt", startedAt_);

    QFile file(registryPath_);
    if(file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        file.write(QJsonDocument(info).toJson(QJsonDocument::Compact));
        file.close();
        hardenRegistryPath(registryPath_, false);
    }
}

void AgentServer::acceptLoop()
{
#ifdef Q_OS_WIN
    SOCKET listener = (SOCKET)listenSocket_;
    while(running_.load()) {
        SOCKET client = accept(listener, nullptr, nullptr);
        if(client == INVALID_SOCKET) {
            if(!running_.load())
                break;
            continue;
        }
        std::thread([this, client]() {
            handleClient((unsigned long long)client);
        }).detach();
    }
#endif
}

void AgentServer::handleClient(unsigned long long clientValue)
{
#ifdef Q_OS_WIN
    SOCKET client = (SOCKET)clientValue;
    DWORD timeout = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

    QByteArray buffer;
    char chunk[4096];
    int headerEnd = -1;
    while(headerEnd < 0 && buffer.size() < MaxHeaderBytes) {
        int received = recv(client, chunk, sizeof(chunk), 0);
        if(received <= 0)
            break;
        buffer.append(chunk, received);
        headerEnd = buffer.indexOf("\r\n\r\n");
    }
    if(headerEnd < 0) {
        writeHttpResponse(client, 400, "Bad Request", "{\"ok\":false,\"error\":\"Malformed HTTP request\"}");
        closesocket(client);
        return;
    }

    QByteArray headerBlock = buffer.left(headerEnd);
    QByteArray body = buffer.mid(headerEnd + 4);
    QList<QByteArray> lines = headerBlock.split('\n');
    if(lines.isEmpty()) {
        writeHttpResponse(client, 400, "Bad Request", "{\"ok\":false,\"error\":\"Malformed HTTP request\"}");
        closesocket(client);
        return;
    }
    QByteArray requestLine = lines.takeFirst().trimmed();
    QList<QByteArray> requestParts = requestLine.split(' ');
    if(requestParts.size() < 2) {
        writeHttpResponse(client, 400, "Bad Request", "{\"ok\":false,\"error\":\"Malformed request line\"}");
        closesocket(client);
        return;
    }
    QByteArray method = requestParts.at(0).toUpper();
    QByteArray path = requestParts.at(1);
    QHash<QByteArray, QByteArray> headers;
    for(const auto& line : lines) {
        int colon = line.indexOf(':');
        if(colon <= 0)
            continue;
        QByteArray name = line.left(colon).trimmed().toLower();
        QByteArray value = line.mid(colon + 1).trimmed();
        headers.insert(name, value);
    }

    int contentLength = 0;
    if(headers.contains("content-length")) {
        bool ok = false;
        contentLength = headers.value("content-length").toInt(&ok);
        if(!ok || contentLength < 0 || contentLength > MaxBodyBytes) {
            writeHttpResponse(client, 413, "Payload Too Large", "{\"ok\":false,\"error\":\"Request body exceeds bound\"}");
            closesocket(client);
            return;
        }
    }
    while(body.size() < contentLength) {
        int received = recv(client, chunk, std::min((int)sizeof(chunk), contentLength - body.size()), 0);
        if(received <= 0)
            break;
        body.append(chunk, received);
    }
    if(body.size() < contentLength) {
        writeHttpResponse(client, 400, "Bad Request", "{\"ok\":false,\"error\":\"Incomplete request body\"}");
        closesocket(client);
        return;
    }
    body.truncate(contentLength);

    if(method == "GET" && path == "/health") {
        QByteArray payload = QByteArray("{\"service\":\"") + AgentServiceName + "\",\"version\":\"" + AgentServerVersion + "\"}";
        writeHttpResponse(client, 200, "OK", payload);
        closesocket(client);
        return;
    }
    if(method != "POST" || path != "/rpc") {
        writeHttpResponse(client, 404, "Not Found", "{\"ok\":false,\"error\":\"Unknown endpoint\"}");
        closesocket(client);
        return;
    }

    QByteArray authorization = headers.value("authorization");
    QByteArray expected = "Bearer " + token_.toUtf8();
    if(!constantTimeEquals(authorization, expected)) {
        writeHttpResponse(client, 401, "Unauthorized", "{\"ok\":false,\"error\":\"Unauthorized\"}");
        closesocket(client);
        return;
    }

    QJsonParseError parseError;
    QJsonDocument document = QJsonDocument::fromJson(body, &parseError);
    if(parseError.error != QJsonParseError::NoError || !document.isObject()) {
        writeHttpResponse(client, 400, "Bad Request", "{\"ok\":false,\"error\":\"Invalid JSON request\"}");
        closesocket(client);
        return;
    }
    QJsonObject request = document.object();
    QString rpcMethod = request.value("method").toString();
    QJsonObject params = request.value("params").toObject();
    QJsonObject response = invokeRpcOnMainThread(rpcMethod, params);
    QByteArray payload = QJsonDocument(response).toJson(QJsonDocument::Compact);
    writeHttpResponse(client, 200, "OK", payload);
    closesocket(client);
#else
    Q_UNUSED(clientValue);
#endif
}

QJsonObject AgentServer::invokeRpcOnMainThread(const QString& method, const QJsonObject& params)
{
    QJsonObject fallback;
    fallback.insert("ok", false);
    fallback.insert("error", QStringLiteral("Agent GUI control is unavailable"));
    if(!QCoreApplication::instance())
        return fallback;

    auto task = std::make_shared<PendingTask>();
    task->work = [this, method, params]() {
        return dispatchRpc(method, params);
    };
    QCoreApplication* app = QCoreApplication::instance();
    bool posted = QMetaObject::invokeMethod(app, [task]() {
        try {
            task->result = task->work();
        } catch(const std::exception& error) {
            QJsonObject result;
            result.insert("ok", false);
            result.insert("error", QString::fromUtf8(error.what()));
            task->result = result;
        } catch(...) {
            QJsonObject result;
            result.insert("ok", false);
            result.insert("error", QStringLiteral("Internal agent error"));
            task->result = result;
        }
        {
            std::lock_guard<std::mutex> lock(task->mutex);
            task->finished = true;
        }
        task->condition.notify_all();
    }, Qt::QueuedConnection);
    if(!posted)
        return fallback;
    std::unique_lock<std::mutex> lock(task->mutex);
    if(!task->condition.wait_for(lock, std::chrono::seconds(30), [task]() { return task->finished; })) {
        QJsonObject result;
        result.insert("ok", false);
        result.insert("error", QStringLiteral("GUI thread did not respond in time"));
        return result;
    }
    return task->result;
}

QJsonObject AgentServer::dispatchRpc(const QString& method, const QJsonObject& params)
{
    QJsonObject envelope;
    try {
        QJsonObject result;
        if(method == "server.info") {
            result = serverInfo();
        } else if(method == "windows.list") {
            result = windowsList(params);
        } else if(method == "windows.close") {
            QString error;
            QWidget* window = resolveWindow(params, error);
            if(!window) {
                envelope.insert("ok", false);
                envelope.insert("error", error);
                return envelope;
            }
            result = windowAction(window, true);
        } else if(method == "windows.activate") {
            QString error;
            QWidget* window = resolveWindow(params, error);
            if(!window) {
                envelope.insert("ok", false);
                envelope.insert("error", error);
                return envelope;
            }
            QPointer<QWidget> guard(window);
            QTimer::singleShot(0, window, [guard]() {
                if(!guard)
                    return;
                if(guard->isMinimized())
                    guard->showNormal();
                guard->raise();
                guard->activateWindow();
            });
            result.insert("queued", true);
            result.insert("windowId", idFor(window, 'w'));
        } else if(method == "actions.list") {
            int total = 0;
            QJsonArray actions = actionsList(params, total);
            result.insert("actions", actions);
            result.insert("total", total);
            result.insert("offset", intParam(params, "offset", 0, 0, 1000000));
            result.insert("limit", intParam(params, "limit", 500, 1, MaxListLimit));
        } else if(method == "actions.invoke") {
            result = actionInvoke(params);
            if(result.contains("error")) {
                envelope.insert("ok", false);
                envelope.insert("error", result.value("error"));
                return envelope;
            }
        } else if(method == "actions.setChecked") {
            result = actionSetChecked(params);
            if(result.contains("error")) {
                envelope.insert("ok", false);
                envelope.insert("error", result.value("error"));
                return envelope;
            }
        } else if(method == "widgets.list") {
            int total = 0;
            QJsonArray widgets = widgetsList(params, total);
            result.insert("widgets", widgets);
            result.insert("total", total);
            result.insert("offset", intParam(params, "offset", 0, 0, 1000000));
            result.insert("limit", intParam(params, "limit", 500, 1, MaxListLimit));
        } else if(method == "widgets.invoke") {
            result = widgetInvoke(params);
            if(result.contains("error")) {
                envelope.insert("ok", false);
                envelope.insert("error", result.value("error"));
                return envelope;
            }
        } else if(method == "widgets.setValue") {
            result = widgetSetValue(params);
            if(result.contains("error")) {
                envelope.insert("ok", false);
                envelope.insert("error", result.value("error"));
                return envelope;
            }
        } else if(method == "widgets.listItems") {
            result = widgetListItems(params);
            if(result.contains("error")) {
                envelope.insert("ok", false);
                envelope.insert("error", result.value("error"));
                return envelope;
            }
        } else if(method == "plugins.list") {
            result = pluginsList();
        } else if(method == "app.exit") {
            result = appExit();
        } else {
            envelope.insert("ok", false);
            envelope.insert("error", QStringLiteral("Unknown agent method: ") + method);
            return envelope;
        }
        envelope.insert("ok", true);
        envelope.insert("result", result);
    } catch(const std::exception& error) {
        envelope.insert("ok", false);
        envelope.insert("error", QString::fromUtf8(error.what()));
    }
    return envelope;
}

QString AgentServer::idFor(QObject* object, QChar prefix) const
{
    if(!object)
        return QString();
    const char propertyName[] = "_wininspectAgentId";
    QString id = object->property(propertyName).toString();
    if(!id.isEmpty() && objectsById_.value(id).data() == object)
        return id;
    id = QStringLiteral("%1%2").arg(prefix).arg(nextId_++);
    object->setProperty(propertyName, id);
    objectsById_.insert(id, QPointer<QObject>(object));
    return id;
}

QObject* AgentServer::resolveId(const QString& id) const
{
    auto found = objectsById_.constFind(id);
    if(found == objectsById_.constEnd() || !found.value())
        return nullptr;
    return found.value().data();
}

QJsonObject AgentServer::serverInfo()
{
    QJsonObject info;
    info.insert("service", QString::fromLatin1(AgentServiceName));
    info.insert("protocolVersion", 1);
    info.insert("version", QString::fromLatin1(AgentServerVersion));
    info.insert("pid", (double)pid_);
    info.insert("creationTime", creationTime_);
    info.insert("port", port_);
    info.insert("elevated", currentProcessElevated());
    info.insert("architecture",
#ifdef _WIN64
                "x64"
#else
                "x32"
#endif
    );
    info.insert("qtVersion", QString::fromLatin1(qVersion()));
    info.insert("executablePath", processExecutablePath());
    info.insert("applicationDirPath", QCoreApplication::applicationDirPath());
    info.insert("startedAt", startedAt_);
    info.insert("topLevelWindowCount", QApplication::topLevelWidgets().size());
    return info;
}

QJsonObject AgentServer::windowToJson(QWidget* widget) const
{
    QJsonObject info;
    if(!widget)
        return info;
    info.insert("id", idFor(widget, 'w'));
    QString title = widget->windowTitle();
    if(title.isEmpty())
        title = widget->accessibleName();
    if(title.isEmpty())
        title = QString::fromLatin1(widget->metaObject()->className());
    info.insert("title", title);
    info.insert("windowTitle", widget->windowTitle());
    info.insert("class", QString::fromLatin1(widget->metaObject()->className()));
    info.insert("objectName", widget->objectName());
    info.insert("visible", widget->isVisible());
    info.insert("hidden", widget->isHidden());
    info.insert("enabled", widget->isEnabled());
    info.insert("modal", widget->isModal());
    info.insert("active", widget->isActiveWindow());
    info.insert("isMainWindow", qobject_cast<QMainWindow*>(widget) != nullptr);
    info.insert("isDialog", qobject_cast<QDialog*>(widget) != nullptr);
    info.insert("isMenu", qobject_cast<QMenu*>(widget) != nullptr);
    info.insert("hwnd", QStringLiteral("0x") + QString::number((qulonglong)widget->winId(), 16));
    QPoint origin = widget->mapToGlobal(QPoint(0, 0));
    info.insert("geometry", geometryObject(origin, widget->size()));
    info.insert("windowState",
                (widget->isMinimized() ? QStringLiteral("minimized,") : QString()) +
                (widget->isMaximized() ? QStringLiteral("maximized,") : QString()) +
                (widget->isFullScreen() ? QStringLiteral("fullscreen") : QString()));
    return info;
}

QJsonObject AgentServer::windowsList(const QJsonObject& params)
{
    bool includeHidden = boolParam(params, "includeHidden", false);
    QString query = params.value("query").toString().trimmed().toLower();
    QList<QWidget*> windows;
    for(QWidget* widget : QApplication::topLevelWidgets()) {
        if(!widget || !widget->isWindow())
            continue;
        if(!includeHidden && !widget->isVisible())
            continue;
        if(qobject_cast<QMenu*>(widget) && !widget->isVisible())
            continue;
        QString title = cleanText(widget->windowTitle()).toLower();
        QString cls = QString::fromLatin1(widget->metaObject()->className()).toLower();
        QString objectName = widget->objectName().toLower();
        if(!query.isEmpty() && !title.contains(query) && !cls.contains(query) && !objectName.contains(query))
            continue;
        windows.append(widget);
    }
    std::sort(windows.begin(), windows.end(), [](QWidget* a, QWidget* b) {
        bool aMain = qobject_cast<QMainWindow*>(a) != nullptr;
        bool bMain = qobject_cast<QMainWindow*>(b) != nullptr;
        if(aMain != bMain)
            return aMain;
        if(a->isActiveWindow() != b->isActiveWindow())
            return a->isActiveWindow();
        return cleanText(a->windowTitle()).compare(cleanText(b->windowTitle()), Qt::CaseInsensitive) < 0;
    });
    QJsonArray array;
    for(QWidget* widget : windows)
        array.append(windowToJson(widget));
    QJsonObject result;
    result.insert("windows", array);
    result.insert("total", array.size());
    result.insert("mainWindowId", [this, windows]() -> QJsonValue {
        for(QWidget* widget : windows) {
            if(qobject_cast<QMainWindow*>(widget))
                return idFor(widget, 'w');
        }
        return QJsonValue(QJsonValue::Null);
    }());
    return result;
}

QJsonObject AgentServer::windowAction(QWidget* window, bool close)
{
    QPointer<QWidget> guard(window);
    QJsonObject result;
    result.insert("windowId", idFor(window, 'w'));
    result.insert("title", cleanText(window->windowTitle()));
    if(close) {
        QTimer::singleShot(0, window, [guard]() {
            if(!guard)
                return;
            if(QDialog* dialog = qobject_cast<QDialog*>(guard.data()))
                dialog->reject();
            else
                guard->close();
        });
        result.insert("queued", true);
        result.insert("action", "close");
    }
    return result;
}

QWidget* AgentServer::resolveWindow(const QJsonObject& params, QString& error) const
{
    QString windowId = params.value("windowId").toString();
    if(!windowId.isEmpty()) {
        QObject* object = resolveId(windowId);
        QWidget* widget = qobject_cast<QWidget*>(object);
        if(!widget) {
            error = QStringLiteral("Unknown windowId: ") + windowId;
            return nullptr;
        }
        return widget;
    }
    QString title = params.value("title").toString();
    QString objectName = params.value("objectName").toString();
    QString text = params.value("text").toString();
    if(title.isEmpty())
        title = text;
    QList<QWidget*> matches;
    for(QWidget* widget : QApplication::topLevelWidgets()) {
        if(!widget || !widget->isWindow())
            continue;
        if(!objectName.isEmpty() && widget->objectName() != objectName)
            continue;
        QString widgetTitle = cleanText(widget->windowTitle());
        if(!title.isEmpty()) {
            if(title.compare(widgetTitle, Qt::CaseInsensitive) == 0 || widgetTitle.contains(title, Qt::CaseInsensitive))
                matches.append(widget);
        } else {
            matches.append(widget);
        }
    }
    if(matches.isEmpty()) {
        error = QStringLiteral("No window matched the selector");
        return nullptr;
    }
    if(matches.size() > 1) {
        QStringList ids;
        for(QWidget* widget : matches.mid(0, 8))
            ids << QStringLiteral("%1 (%2)").arg(idFor(widget, 'w'), cleanText(widget->windowTitle()));
        error = QStringLiteral("Ambiguous window selector; candidates: ") + ids.join(", ");
        return nullptr;
    }
    return matches.first();
}

QHash<QAction*, AgentServer::ActionRecord> AgentServer::collectActions() const
{
    QHash<QAction*, ActionRecord> records;
    auto add = [&records](QAction* action, const QString& fullPath, const QString& menuPath, bool isMenu) {
        if(!action)
            return;
        ActionRecord& record = records[action];
        record.action = action;
        if(!fullPath.isEmpty() && !record.fullPaths.contains(fullPath))
            record.fullPaths.append(fullPath);
        if(!menuPath.isEmpty() && !record.menuPaths.contains(menuPath))
            record.menuPaths.append(menuPath);
        record.isMenu = record.isMenu || isMenu;
    };

    QSet<QMenu*> visitedMenus;
    std::function<void(QMenu*, const QStringList&)> walkMenu;
    walkMenu = [&](QMenu* menu, const QStringList& prefix) {
        if(!menu || visitedMenus.contains(menu))
            return;
        visitedMenus.insert(menu);
        for(QAction* action : menu->actions()) {
            if(!action || action->isSeparator())
                continue;
            QString title = cleanText(action->text());
            if(title.isEmpty())
                title = action->objectName().isEmpty() ? QStringLiteral("(unnamed)") : action->objectName();
            if(action->menu()) {
                QStringList nextPrefix = prefix;
                nextPrefix.append(title);
                QString menuPath = nextPrefix.join(QStringLiteral(" > "));
                add(action, menuPath, prefix.join(QStringLiteral(" > ")), true);
                walkMenu(action->menu(), nextPrefix);
            } else {
                QString menuPath = prefix.join(QStringLiteral(" > "));
                QString fullPath = menuPath.isEmpty() ? title : menuPath + QStringLiteral(" > ") + title;
                add(action, fullPath, menuPath, false);
            }
        }
    };

    for(QWidget* widget : QApplication::topLevelWidgets()) {
        if(!widget)
            continue;
        for(QMenuBar* menuBar : widget->findChildren<QMenuBar*>()) {
            for(QAction* action : menuBar->actions()) {
                if(!action)
                    continue;
                QString title = cleanText(action->text());
                if(action->menu()) {
                    add(action, title, QString(), true);
                    walkMenu(action->menu(), QStringList{title});
                } else {
                    add(action, title, QString(), false);
                }
            }
        }
    }
    for(QWidget* widget : QApplication::allWidgets()) {
        if(!widget)
            continue;
        if(QMenu* menu = qobject_cast<QMenu*>(widget)) {
            if(!visitedMenus.contains(menu)) {
                QString title = cleanText(menu->title());
                walkMenu(menu, title.isEmpty() ? QStringList() : QStringList{title});
            }
        }
        for(QAction* action : widget->actions()) {
            if(!action || action->isSeparator() || records.contains(action))
                continue;
            QString title = cleanText(action->text());
            add(action, title.isEmpty() ? action->objectName() : title, QString(), action->menu() != nullptr);
        }
        for(QAction* action : widget->findChildren<QAction*>()) {
            if(!action || action->isSeparator() || records.contains(action))
                continue;
            QString title = cleanText(action->text());
            add(action, title.isEmpty() ? action->objectName() : title, QString(), action->menu() != nullptr);
        }
    }
    return records;
}

QJsonArray AgentServer::actionsList(const QJsonObject& params, int& totalOut)
{
    QHash<QAction*, ActionRecord> records = collectActions();
    struct Item
    {
        QAction* action;
        const ActionRecord* record;
        QString path;
    };
    QList<Item> items;
    items.reserve(records.size());
    for(auto it = records.begin(); it != records.end(); ++it) {
        if(!it.value().action)
            continue;
        QString path = it.value().fullPaths.isEmpty() ? cleanText(it.key()->text()) : it.value().fullPaths.first();
        items.append({it.key(), &it.value(), path});
    }
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
        int cmp = a.path.compare(b.path, Qt::CaseInsensitive);
        if(cmp != 0)
            return cmp < 0;
        return a.action->objectName() < b.action->objectName();
    });

    QString query = params.value("query").toString().trimmed().toLower();
    QString menuFilter = params.value("menu").toString().trimmed().toLower();
    QString menuPathFilter = params.value("menuPath").toString().trimmed().toLower();
    bool hasEnabledFilter = params.contains("enabled");
    bool enabledFilter = boolParam(params, "enabled", true);
    bool hasVisibleFilter = params.contains("visible");
    bool visibleFilter = boolParam(params, "visible", true);
    bool includeMenus = boolParam(params, "includeMenus", true);
    bool onlyChecked = boolParam(params, "checkedOnly", false);
    int offset = intParam(params, "offset", 0, 0, 1000000);
    int limit = intParam(params, "limit", 500, 1, MaxListLimit);

    QList<QJsonObject> filtered;
    for(const Item& item : items) {
        QAction* action = item.action;
        if(!includeMenus && item.record->isMenu)
            continue;
        if(hasEnabledFilter && action->isEnabled() != enabledFilter)
            continue;
        if(hasVisibleFilter && action->isVisible() != visibleFilter)
            continue;
        if(onlyChecked && !action->isChecked())
            continue;
        QStringList fullPaths = item.record->fullPaths;
        QStringList menuPaths = item.record->menuPaths;
        if(fullPaths.isEmpty())
            fullPaths << item.path;
        QString primaryMenu = menuPaths.isEmpty() ? QString() : menuPaths.first();
        if(!menuFilter.isEmpty()) {
            bool found = false;
            for(const auto& menu : menuPaths)
                if(menu.toLower().contains(menuFilter)) { found = true; break; }
            if(!found)
                for(const auto& path : fullPaths)
                    if(path.toLower().contains(menuFilter)) { found = true; break; }
            if(!found)
                continue;
        }
        if(!menuPathFilter.isEmpty()) {
            bool found = false;
            for(const auto& path : fullPaths)
                if(path.toLower() == menuPathFilter || path.toLower().contains(menuPathFilter)) { found = true; break; }
            if(!found)
                continue;
        }
        QString text = cleanText(action->text());
        if(!query.isEmpty()) {
            bool found = text.toLower().contains(query) ||
                         action->objectName().toLower().contains(query) ||
                         action->toolTip().toLower().contains(query) ||
                         item.record->fullPaths.join(' ').toLower().contains(query);
            if(!found)
                continue;
        }
        QJsonObject json;
        json.insert("id", idFor(action, 'a'));
        json.insert("text", text);
        json.insert("rawText", action->text());
        json.insert("objectName", action->objectName());
        json.insert("toolTip", action->toolTip());
        json.insert("statusTip", action->statusTip());
        QString shortcut = action->shortcut().toString(QKeySequence::NativeText);
        json.insert("shortcut", shortcut);
        json.insert("enabled", action->isEnabled());
        json.insert("visible", action->isVisible());
        json.insert("checkable", action->isCheckable());
        json.insert("checked", action->isChecked());
        json.insert("isMenu", item.record->isMenu);
        json.insert("isSeparator", action->isSeparator());
        json.insert("menuPath", primaryMenu);
        json.insert("fullPath", item.path);
        json.insert("menuPaths", jsonArrayFromStrings(menuPaths));
        json.insert("fullPaths", jsonArrayFromStrings(fullPaths));
        filtered.append(json);
    }
    totalOut = filtered.size();
    QJsonArray result;
    for(int index = offset; index < filtered.size() && result.size() < limit; ++index)
        result.append(filtered.at(index));
    return result;
}

QAction* AgentServer::resolveAction(const QJsonObject& params, QString& error, QString& ambiguous) const
{
    QString actionId = params.value("actionId").toString();
    if(actionId.isEmpty())
        actionId = params.value("id").toString();
    if(!actionId.isEmpty()) {
        QObject* object = resolveId(actionId);
        QAction* action = qobject_cast<QAction*>(object);
        if(!action) {
            error = QStringLiteral("Unknown actionId: ") + actionId;
            return nullptr;
        }
        return action;
    }
    QString text = params.value("text").toString().trimmed();
    QString menuPath = params.value("menuPath").toString().trimmed();
    if(menuPath.isEmpty())
        menuPath = params.value("path").toString().trimmed();
    QString objectName = params.value("objectName").toString().trimmed();
    if(text.isEmpty() && menuPath.isEmpty() && objectName.isEmpty()) {
        error = QStringLiteral("Provide actionId, objectName, text or menuPath");
        return nullptr;
    }
    QHash<QAction*, ActionRecord> records = collectActions();
    QList<QPair<QAction*, int>> matches;
    for(auto it = records.begin(); it != records.end(); ++it) {
        QAction* action = it.key();
        const ActionRecord& record = it.value();
        if(!action)
            continue;
        if(!objectName.isEmpty() && action->objectName() != objectName)
            continue;
        if(!menuPath.isEmpty()) {
            bool found = false;
            for(const auto& path : record.fullPaths) {
                if(path.compare(menuPath, Qt::CaseInsensitive) == 0) { found = true; break; }
            }
            if(!found)
                for(const auto& path : record.fullPaths)
                    if(path.contains(menuPath, Qt::CaseInsensitive)) { found = true; break; }
            if(!found)
                continue;
        }
        int score = 0;
        if(!text.isEmpty()) {
            QString candidate = cleanText(action->text());
            if(candidate.compare(text, Qt::CaseInsensitive) == 0)
                score = 2;
            else if(candidate.contains(text, Qt::CaseInsensitive))
                score = 1;
            else
                continue;
        } else {
            score = 2;
        }
        matches.append({action, score});
    }
    if(matches.isEmpty()) {
        error = QStringLiteral("No action matched the selector");
        return nullptr;
    }
    int best = 0;
    for(const auto& match : matches)
        best = std::max(best, match.second);
    QList<QAction*> bestMatches;
    for(const auto& match : matches)
        if(match.second == best)
            bestMatches.append(match.first);
    if(bestMatches.size() > 1) {
        QStringList candidates;
        for(QAction* action : bestMatches.mid(0, 8)) {
            const ActionRecord& record = records[action];
            candidates << QStringLiteral("%1 (%2)").arg(record.fullPaths.isEmpty() ? cleanText(action->text()) : record.fullPaths.first(), action->objectName());
        }
        ambiguous = QStringLiteral("Ambiguous action selector; candidates: ") + candidates.join(", ");
        error = ambiguous;
        return nullptr;
    }
    return bestMatches.first();
}

QJsonObject AgentServer::actionInvoke(const QJsonObject& params)
{
    QString error, ambiguous;
    QAction* action = resolveAction(params, error, ambiguous);
    QJsonObject result;
    if(!action) {
        result.insert("error", error);
        return result;
    }
    if(!action->isEnabled()) {
        result.insert("error", QStringLiteral("Action is disabled: ") + cleanText(action->text()));
        return result;
    }
    QPointer<QAction> guard(action);
    QTimer::singleShot(0, action, [guard, params]() {
        if(!guard)
            return;
        if(guard->isCheckable() && params.contains("checked")) {
            bool checked = false;
            if(jsonScalarToBool(params.value("checked"), checked))
                guard->setChecked(checked);
        }
        guard->trigger();
    });
    QStringList paths = collectActions().value(action).fullPaths;
    result.insert("queued", true);
    result.insert("actionId", idFor(action, 'a'));
    result.insert("text", cleanText(action->text()));
    result.insert("objectName", action->objectName());
    result.insert("fullPath", paths.isEmpty() ? cleanText(action->text()) : paths.first());
    result.insert("checkable", action->isCheckable());
    result.insert("checked", action->isChecked());
    return result;
}

QJsonObject AgentServer::actionSetChecked(const QJsonObject& params)
{
    QString error, ambiguous;
    QAction* action = resolveAction(params, error, ambiguous);
    QJsonObject result;
    if(!action) {
        result.insert("error", error);
        return result;
    }
    if(!action->isCheckable()) {
        result.insert("error", QStringLiteral("Action is not checkable: ") + cleanText(action->text()));
        return result;
    }
    bool checked = false;
    if(!jsonScalarToBool(params.value("checked"), checked)) {
        result.insert("error", QStringLiteral("Provide boolean 'checked'"));
        return result;
    }
    QPointer<QAction> guard(action);
    QTimer::singleShot(0, action, [guard, checked]() {
        if(guard)
            guard->setChecked(checked);
    });
    result.insert("queued", true);
    result.insert("actionId", idFor(action, 'a'));
    result.insert("checked", checked);
    return result;
}

namespace
{
QString widgetTypeName(QWidget* widget)
{
    if(!widget)
        return QString();
    if(qobject_cast<QCheckBox*>(widget))
        return QStringLiteral("checkbox");
    if(qobject_cast<QRadioButton*>(widget))
        return QStringLiteral("radio");
    if(qobject_cast<QPushButton*>(widget))
        return QStringLiteral("button");
    if(qobject_cast<QToolButton*>(widget))
        return QStringLiteral("toolbutton");
    if(qobject_cast<QAbstractButton*>(widget))
        return QStringLiteral("button");
    if(qobject_cast<QLineEdit*>(widget))
        return QStringLiteral("lineedit");
    if(qobject_cast<QTextEdit*>(widget))
        return QStringLiteral("textedit");
    if(qobject_cast<QPlainTextEdit*>(widget))
        return QStringLiteral("plaintextedit");
    if(qobject_cast<QComboBox*>(widget))
        return QStringLiteral("combobox");
    if(qobject_cast<QDoubleSpinBox*>(widget))
        return QStringLiteral("doublespinbox");
    if(qobject_cast<QSpinBox*>(widget))
        return QStringLiteral("spinbox");
    if(qobject_cast<QAbstractSlider*>(widget))
        return QStringLiteral("slider");
    if(qobject_cast<QProgressBar*>(widget))
        return QStringLiteral("progressbar");
    if(qobject_cast<QTabWidget*>(widget))
        return QStringLiteral("tabwidget");
    if(qobject_cast<QTabBar*>(widget))
        return QStringLiteral("tabbar");
    if(qobject_cast<QListWidget*>(widget))
        return QStringLiteral("list");
    if(qobject_cast<QTreeWidget*>(widget))
        return QStringLiteral("tree");
    if(qobject_cast<QTableWidget*>(widget))
        return QStringLiteral("table");
    if(qobject_cast<QAbstractItemView*>(widget))
        return QStringLiteral("itemview");
    if(qobject_cast<QGroupBox*>(widget))
        return QStringLiteral("group");
    if(qobject_cast<QLabel*>(widget))
        return QStringLiteral("label");
    if(qobject_cast<QMenuBar*>(widget))
        return QStringLiteral("menubar");
    if(qobject_cast<QToolBar*>(widget))
        return QStringLiteral("toolbar");
    if(qobject_cast<QStatusBar*>(widget))
        return QStringLiteral("statusbar");
    if(qobject_cast<QDialogButtonBox*>(widget))
        return QStringLiteral("buttonbox");
    return QStringLiteral("widget");
}

bool isInternalWidget(QWidget* widget)
{
    if(!widget)
        return true;
    if(qobject_cast<QMenu*>(widget) || qobject_cast<QScrollBar*>(widget))
        return true;
    const QString className = QString::fromLatin1(widget->metaObject()->className());
    static const QSet<QString> internalClasses = {
        QStringLiteral("QComboBoxListView"),
        QStringLiteral("QComboBoxPrivateContainer"),
        QStringLiteral("QTipLabel"),
        QStringLiteral("QMenu"),
        QStringLiteral("QScrollBar"),
        QStringLiteral("QSplitterHandle"),
        QStringLiteral("QMdiArea"),
        QStringLiteral("QWorkspace")
    };
    return internalClasses.contains(className);
}

QString widgetText(QWidget* widget)
{
    if(!widget)
        return QString();
    if(auto* button = qobject_cast<QAbstractButton*>(widget))
        return button->text();
    if(auto* label = qobject_cast<QLabel*>(widget))
        return label->text();
    if(auto* line = qobject_cast<QLineEdit*>(widget))
        return line->text();
    if(auto* text = qobject_cast<QTextEdit*>(widget))
        return text->toPlainText();
    if(auto* plain = qobject_cast<QPlainTextEdit*>(widget))
        return plain->toPlainText();
    if(auto* combo = qobject_cast<QComboBox*>(widget))
        return combo->currentText();
    if(auto* spin = qobject_cast<QSpinBox*>(widget))
        return spin->text();
    if(auto* dspin = qobject_cast<QDoubleSpinBox*>(widget))
        return dspin->text();
    if(auto* group = qobject_cast<QGroupBox*>(widget))
        return group->title();
    if(auto* tabs = qobject_cast<QTabWidget*>(widget))
        return tabs->currentIndex() >= 0 ? tabs->tabText(tabs->currentIndex()) : QString();
    if(auto* bar = qobject_cast<QTabBar*>(widget))
        return bar->currentIndex() >= 0 ? bar->tabText(bar->currentIndex()) : QString();
    if(auto* list = qobject_cast<QListWidget*>(widget))
        return list->currentItem() ? list->currentItem()->text() : QString();
    if(auto* tree = qobject_cast<QTreeWidget*>(widget))
        return tree->currentItem() ? tree->currentItem()->text(tree->currentColumn()) : QString();
    return widget->windowTitle();
}

QJsonArray boundedStrings(const QStringList& values, int maximum = 200)
{
    QJsonArray array;
    int count = 0;
    for(const auto& value : values) {
        if(count++ >= maximum)
            break;
        array.append(value);
    }
    return array;
}

QStringList comboItems(QComboBox* combo)
{
    QStringList items;
    if(!combo)
        return items;
    for(int index = 0; index < combo->count() && index < 200; ++index)
        items.append(combo->itemText(index));
    return items;
}

QStringList tabWidgetItems(QTabWidget* widget)
{
    QStringList items;
    if(!widget)
        return items;
    for(int index = 0; index < widget->count() && index < 200; ++index)
        items.append(widget->tabText(index));
    return items;
}

QStringList tabBarItems(QTabBar* widget)
{
    QStringList items;
    if(!widget)
        return items;
    for(int index = 0; index < widget->count() && index < 200; ++index)
        items.append(widget->tabText(index));
    return items;
}

QStringList listWidgetItems(QListWidget* widget)
{
    QStringList items;
    if(!widget)
        return items;
    for(int index = 0; index < widget->count() && index < 200; ++index)
        items.append(widget->item(index)->text());
    return items;
}
}

QJsonObject AgentServer::widgetToJson(QWidget* widget, QWidget* top, const QString& windowId, const QString& parentId) const
{
    QJsonObject info;
    if(!widget)
        return info;
    info.insert("id", idFor(widget, 'c'));
    info.insert("windowId", windowId);
    info.insert("parentId", parentId);
    info.insert("type", widgetTypeName(widget));
    info.insert("class", QString::fromLatin1(widget->metaObject()->className()));
    info.insert("objectName", widget->objectName());
    info.insert("accessibleName", widget->accessibleName());
    info.insert("toolTip", widget->toolTip());
    info.insert("text", widgetText(widget).left(16384));
    info.insert("enabled", widget->isEnabled());
    info.insert("visible", widget->isVisible());
    info.insert("visibleToWindow", top ? widget->isVisibleTo(top) : widget->isVisible());
    info.insert("hidden", widget->isHidden());
    info.insert("geometry", geometryObject(widget->mapTo(top ? top : widget, QPoint(0, 0)), widget->size()));

    if(auto* button = qobject_cast<QAbstractButton*>(widget)) {
        info.insert("checkable", button->isCheckable());
        info.insert("checked", button->isChecked());
        if(button->isCheckable())
            info.insert("value", button->isChecked());
    }
    if(auto* line = qobject_cast<QLineEdit*>(widget)) {
        info.insert("readOnly", line->isReadOnly());
        info.insert("placeholderText", line->placeholderText());
        info.insert("maxLength", line->maxLength());
        info.insert("value", line->text());
    } else if(auto* text = qobject_cast<QTextEdit*>(widget)) {
        info.insert("readOnly", text->isReadOnly());
        info.insert("placeholderText", text->placeholderText());
        info.insert("value", text->toPlainText().left(16384));
    } else if(auto* plain = qobject_cast<QPlainTextEdit*>(widget)) {
        info.insert("readOnly", plain->isReadOnly());
        info.insert("placeholderText", plain->placeholderText());
        info.insert("value", plain->toPlainText().left(16384));
    } else if(auto* combo = qobject_cast<QComboBox*>(widget)) {
        info.insert("editable", combo->isEditable());
        info.insert("currentIndex", combo->currentIndex());
        info.insert("count", combo->count());
        info.insert("value", combo->currentText());
        info.insert("items", jsonArrayFromStrings(comboItems(combo)));
    } else if(auto* dspin = qobject_cast<QDoubleSpinBox*>(widget)) {
        info.insert("readOnly", dspin->isReadOnly());
        info.insert("minimum", dspin->minimum());
        info.insert("maximum", dspin->maximum());
        info.insert("value", dspin->value());
    } else if(auto* spin = qobject_cast<QSpinBox*>(widget)) {
        info.insert("readOnly", spin->isReadOnly());
        info.insert("minimum", spin->minimum());
        info.insert("maximum", spin->maximum());
        info.insert("value", spin->value());
    } else if(auto* slider = qobject_cast<QAbstractSlider*>(widget)) {
        info.insert("minimum", slider->minimum());
        info.insert("maximum", slider->maximum());
        info.insert("value", slider->value());
    } else if(auto* progress = qobject_cast<QProgressBar*>(widget)) {
        info.insert("value", progress->value());
        info.insert("minimum", progress->minimum());
        info.insert("maximum", progress->maximum());
    } else if(auto* tabs = qobject_cast<QTabWidget*>(widget)) {
        info.insert("count", tabs->count());
        info.insert("currentIndex", tabs->currentIndex());
        info.insert("value", tabs->currentIndex());
        info.insert("items", boundedStrings(tabWidgetItems(tabs)));
    } else if(auto* bar = qobject_cast<QTabBar*>(widget)) {
        info.insert("count", bar->count());
        info.insert("currentIndex", bar->currentIndex());
        info.insert("value", bar->currentIndex());
        info.insert("items", boundedStrings(tabBarItems(bar)));
    } else if(auto* list = qobject_cast<QListWidget*>(widget)) {
        info.insert("count", list->count());
        info.insert("currentRow", list->currentRow());
        info.insert("value", list->currentRow());
        info.insert("items", boundedStrings(listWidgetItems(list)));
    } else if(auto* view = qobject_cast<QAbstractItemView*>(widget)) {
        QAbstractItemModel* model = view->model();
        info.insert("currentRow", view->currentIndex().isValid() ? view->currentIndex().row() : -1);
        info.insert("currentColumn", view->currentIndex().isValid() ? view->currentIndex().column() : -1);
        if(model) {
            info.insert("rowCount", model->rowCount());
            info.insert("columnCount", model->columnCount());
        }
    }
    return info;
}

QJsonArray AgentServer::widgetsList(const QJsonObject& params, int& totalOut)
{
    bool includeHidden = boolParam(params, "includeHidden", true);
    QString query = params.value("query").toString().trimmed().toLower();
    QString typeFilter = params.value("type").toString().trimmed().toLower();
    QString classFilter = params.value("class").toString().trimmed().toLower();
    QString objectNameFilter = params.value("objectName").toString();
    int offset = intParam(params, "offset", 0, 0, 1000000);
    int limit = intParam(params, "limit", 500, 1, MaxListLimit);

    QList<QWidget*> windows;
    QString windowId = params.value("windowId").toString();
    if(!windowId.isEmpty()) {
        QObject* object = resolveId(windowId);
        QWidget* window = qobject_cast<QWidget*>(object);
        if(!window) {
            totalOut = 0;
            return QJsonArray();
        }
        windows.append(window);
    } else {
        for(QWidget* widget : QApplication::topLevelWidgets()) {
            if(!widget || !widget->isWindow())
                continue;
            if(!includeHidden && !widget->isVisible())
                continue;
            if(qobject_cast<QMenu*>(widget) && !widget->isVisible())
                continue;
            windows.append(widget);
        }
        std::sort(windows.begin(), windows.end(), [](QWidget* a, QWidget* b) {
            bool aMain = qobject_cast<QMainWindow*>(a) != nullptr;
            bool bMain = qobject_cast<QMainWindow*>(b) != nullptr;
            if(aMain != bMain)
                return aMain;
            return cleanText(a->windowTitle()).compare(cleanText(b->windowTitle()), Qt::CaseInsensitive) < 0;
        });
    }

    QList<QJsonObject> collected;
    totalOut = 0;
    for(QWidget* window : windows) {
        const QString topId = idFor(window, 'w');
        std::function<void(QWidget*, const QString&)> visit = [&](QWidget* parent, const QString& parentIncludedId) {
            const auto children = parent->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly);
            for(QWidget* child : children) {
                if(!child || child->isWindow())
                    continue;
                QString type = widgetTypeName(child);
                bool include = type != QStringLiteral("widget") && !isInternalWidget(child);
                if(!include && !child->objectName().isEmpty() && !isInternalWidget(child))
                    include = true;
                if(include && !includeHidden && !child->isVisible())
                    include = false;
                QString nextParent = parentIncludedId;
                if(include) {
                    QString childId = idFor(child, 'c');
                    bool matches = true;
                    if(!typeFilter.isEmpty() && type.toLower() != typeFilter && QString::fromLatin1(child->metaObject()->className()).toLower() != typeFilter)
                        matches = false;
                    if(matches && !classFilter.isEmpty() && !QString::fromLatin1(child->metaObject()->className()).toLower().contains(classFilter))
                        matches = false;
                    if(matches && !objectNameFilter.isEmpty() && child->objectName() != objectNameFilter)
                        matches = false;
                    if(matches && !query.isEmpty()) {
                        QString haystack = widgetText(child) + " " + child->objectName() + " " +
                                           QString::fromLatin1(child->metaObject()->className()) + " " + type + " " + child->toolTip();
                        if(!haystack.toLower().contains(query))
                            matches = false;
                    }
                    if(matches) {
                        QJsonObject json = widgetToJson(child, window, topId, parentIncludedId.isEmpty() ? topId : parentIncludedId);
                        collected.append(json);
                        ++totalOut;
                    }
                    nextParent = childId;
                }
                visit(child, nextParent);
            }
        };
        visit(window, topId);
    }

    QJsonArray result;
    for(int index = offset; index < collected.size() && result.size() < limit; ++index)
        result.append(collected.at(index));
    return result;
}

QWidget* AgentServer::resolveWidget(const QJsonObject& params, QString& error) const
{
    QString widgetId = params.value("widgetId").toString();
    if(widgetId.isEmpty())
        widgetId = params.value("id").toString();
    if(!widgetId.isEmpty()) {
        QObject* object = resolveId(widgetId);
        QWidget* widget = qobject_cast<QWidget*>(object);
        if(!widget) {
            error = QStringLiteral("Unknown widgetId: ") + widgetId;
            return nullptr;
        }
        return widget;
    }

    QString windowId = params.value("windowId").toString();
    QString objectName = params.value("objectName").toString();
    QString text = params.value("text").toString().trimmed();
    QString typeFilter = params.value("type").toString().trimmed().toLower();
    QString classFilter = params.value("class").toString().trimmed().toLower();
    if(windowId.isEmpty() && objectName.isEmpty() && text.isEmpty() && typeFilter.isEmpty() && classFilter.isEmpty()) {
        error = QStringLiteral("Provide widgetId or a selector (windowId, objectName, text, type, class)");
        return nullptr;
    }

    QList<QWidget*> windows;
    if(!windowId.isEmpty()) {
        QObject* object = resolveId(windowId);
        QWidget* window = qobject_cast<QWidget*>(object);
        if(!window) {
            error = QStringLiteral("Unknown windowId: ") + windowId;
            return nullptr;
        }
        windows.append(window);
    } else {
        for(QWidget* widget : QApplication::topLevelWidgets()) {
            if(widget && widget->isWindow() && widget->isVisible() && !qobject_cast<QMenu*>(widget))
                windows.append(widget);
        }
    }

    QList<QPair<QWidget*, int>> matches; // score: 2 exact text, 1 contains
    std::function<void(QWidget*)> visit = [&](QWidget* parent) {
        const auto children = parent->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly);
        for(QWidget* child : children) {
            if(!child || child->isWindow() || isInternalWidget(child))
                continue;
            bool matchesSelector = true;
            if(!objectName.isEmpty() && child->objectName() != objectName)
                matchesSelector = false;
            if(matchesSelector && !typeFilter.isEmpty()) {
                if(widgetTypeName(child).toLower() != typeFilter &&
                   QString::fromLatin1(child->metaObject()->className()).toLower() != typeFilter)
                    matchesSelector = false;
            }
            if(matchesSelector && !classFilter.isEmpty()) {
                if(!QString::fromLatin1(child->metaObject()->className()).toLower().contains(classFilter))
                    matchesSelector = false;
            }
            int score = 2;
            if(matchesSelector && !text.isEmpty()) {
                QString candidate = widgetText(child).trimmed();
                if(candidate.compare(text, Qt::CaseInsensitive) == 0)
                    score = 2;
                else if(candidate.contains(text, Qt::CaseInsensitive))
                    score = 1;
                else
                    matchesSelector = false;
            }
            if(matchesSelector)
                matches.append({child, score});
            visit(child);
        }
    };
    for(QWidget* window : windows)
        visit(window);

    if(matches.isEmpty()) {
        error = QStringLiteral("No widget matched the selector");
        return nullptr;
    }
    int best = 0;
    for(const auto& match : matches)
        best = std::max(best, match.second);
    QList<QWidget*> bestMatches;
    for(const auto& match : matches)
        if(match.second == best)
            bestMatches.append(match.first);
    if(bestMatches.size() > 1 && params.contains("index")) {
        int index = intParam(params, "index", 0, 0, bestMatches.size() - 1);
        return bestMatches.at(index);
    }
    if(bestMatches.size() > 1) {
        QStringList candidates;
        for(QWidget* widget : bestMatches.mid(0, 8)) {
            candidates << QStringLiteral("%1(type=%2, text=%3, objectName=%4)").arg(
                idFor(widget, 'c'), widgetTypeName(widget), cleanText(widgetText(widget)).left(60), widget->objectName());
        }
        error = QStringLiteral("Ambiguous widget selector; candidates: ") + candidates.join(", ");
        return nullptr;
    }
    return bestMatches.first();
}

QJsonObject AgentServer::widgetInvoke(const QJsonObject& params)
{
    QString error;
    QWidget* widget = resolveWidget(params, error);
    QJsonObject result;
    if(!widget) {
        result.insert("error", error);
        return result;
    }
    if(!widget->isEnabled()) {
        result.insert("error", QStringLiteral("Widget is disabled: ") + widget->objectName());
        return result;
    }
    QAbstractButton* button = qobject_cast<QAbstractButton*>(widget);
    if(!button) {
        result.insert("error", QStringLiteral("Widget cannot be clicked; use widgets.setValue for inputs or actions.invoke for menu actions"));
        return result;
    }
    QPointer<QAbstractButton> guard(button);
    QTimer::singleShot(0, button, [guard]() {
        if(guard)
            guard->click();
    });
    result.insert("queued", true);
    result.insert("widgetId", idFor(widget, 'c'));
    result.insert("type", widgetTypeName(widget));
    result.insert("text", cleanText(widgetText(widget)));
    result.insert("objectName", widget->objectName());
    return result;
}

QJsonObject AgentServer::widgetSetValue(const QJsonObject& params)
{
    QString error;
    QWidget* widget = resolveWidget(params, error);
    QJsonObject result;
    if(!widget) {
        result.insert("error", error);
        return result;
    }

    QJsonValue value = params.contains("value") ? params.value("value") : params.value("text");
    auto boolValue = [&](bool fallback) {
        bool parsed = fallback;
        if(params.contains("checked"))
            jsonScalarToBool(params.value("checked"), parsed);
        else if(params.contains("value"))
            jsonScalarToBool(params.value("value"), parsed);
        return parsed;
    };

    if(QAbstractButton* button = qobject_cast<QAbstractButton*>(widget)) {
        if(!button->isCheckable()) {
            result.insert("error", QStringLiteral("Button is not checkable; use widgets.invoke"));
            return result;
        }
        button->setChecked(boolValue(!button->isChecked()));
    } else if(QLineEdit* line = qobject_cast<QLineEdit*>(widget)) {
        line->setText(jsonScalarToString(value));
    } else if(QTextEdit* textEdit = qobject_cast<QTextEdit*>(widget)) {
        textEdit->setPlainText(jsonScalarToString(value));
    } else if(QPlainTextEdit* plain = qobject_cast<QPlainTextEdit*>(widget)) {
        plain->setPlainText(jsonScalarToString(value));
    } else if(QSpinBox* spin = qobject_cast<QSpinBox*>(widget)) {
        bool ok = false;
        int number = jsonScalarToString(value).toInt(&ok);
        if(!ok) {
            number = value.toInt();
            ok = true;
        }
        spin->setValue(number);
    } else if(QDoubleSpinBox* dspin = qobject_cast<QDoubleSpinBox*>(widget)) {
        bool ok = false;
        double number = jsonScalarToString(value).toDouble(&ok);
        if(!ok) {
            number = value.toDouble();
            ok = true;
        }
        dspin->setValue(number);
    } else if(QAbstractSlider* slider = qobject_cast<QAbstractSlider*>(widget)) {
        bool ok = false;
        int number = jsonScalarToString(value).toInt(&ok);
        if(!ok) {
            result.insert("error", QStringLiteral("Slider value must be an integer"));
            return result;
        }
        slider->setValue(number);
    } else if(QComboBox* combo = qobject_cast<QComboBox*>(widget)) {
        if(params.contains("index")) {
            int index = intParam(params, "index", -1, -1, combo->count() - 1);
            if(index < 0 || index >= combo->count()) {
                result.insert("error", QStringLiteral("Combo index out of range"));
                return result;
            }
            combo->setCurrentIndex(index);
        } else {
            QString text = jsonScalarToString(params.contains("text") ? params.value("text") : value);
            int index = combo->findText(text, Qt::MatchExactly);
            if(index < 0)
                index = combo->findText(text, Qt::MatchFixedString);
            if(index < 0) {
                for(int i = 0; i < combo->count(); ++i) {
                    if(combo->itemText(i).contains(text, Qt::CaseInsensitive)) {
                        index = i;
                        break;
                    }
                }
            }
            if(index < 0 && value.isDouble()) {
                int numeric = value.toInt(-1);
                if(numeric >= 0 && numeric < combo->count())
                    index = numeric;
            }
            if(index < 0) {
                if(combo->isEditable())
                    combo->setEditText(text);
                else {
                    result.insert("error", QStringLiteral("Combo item not found: ") + text + QStringLiteral("; available: ") + comboItems(combo).join(QStringLiteral(", ")));
                    return result;
                }
            } else {
                combo->setCurrentIndex(index);
            }
        }
    } else if(QTabWidget* tabs = qobject_cast<QTabWidget*>(widget)) {
        int index = -1;
        if(params.contains("index"))
            index = intParam(params, "index", -1, -1, tabs->count() - 1);
        else {
            QString text = jsonScalarToString(value);
            for(int i = 0; i < tabs->count(); ++i) {
                if(tabs->tabText(i).compare(text, Qt::CaseInsensitive) == 0)
                    index = i;
            }
            if(index < 0)
                index = text.toInt();
        }
        if(index < 0 || index >= tabs->count()) {
            result.insert("error", QStringLiteral("Tab not found"));
            return result;
        }
        tabs->setCurrentIndex(index);
    } else if(QTabBar* bar = qobject_cast<QTabBar*>(widget)) {
        int index = -1;
        if(params.contains("index"))
            index = intParam(params, "index", -1, -1, bar->count() - 1);
        else {
            QString text = jsonScalarToString(value);
            for(int i = 0; i < bar->count(); ++i) {
                if(bar->tabText(i).compare(text, Qt::CaseInsensitive) == 0)
                    index = i;
            }
            if(index < 0)
                index = text.toInt();
        }
        if(index < 0 || index >= bar->count()) {
            result.insert("error", QStringLiteral("Tab not found"));
            return result;
        }
        bar->setCurrentIndex(index);
    } else if(QListWidget* list = qobject_cast<QListWidget*>(widget)) {
        int row = -1;
        if(params.contains("row"))
            row = intParam(params, "row", -1, -1, list->count() - 1);
        else if(params.contains("index"))
            row = intParam(params, "index", -1, -1, list->count() - 1);
        else {
            QString text = jsonScalarToString(value);
            for(int i = 0; i < list->count(); ++i) {
                if(list->item(i)->text().compare(text, Qt::CaseInsensitive) == 0) {
                    row = i;
                    break;
                }
            }
        }
        if(row < 0 || row >= list->count()) {
            result.insert("error", QStringLiteral("List row not found"));
            return result;
        }
        list->setCurrentRow(row);
        if(params.contains("checked") && list->item(row)->flags().testFlag(Qt::ItemIsUserCheckable))
            list->item(row)->setCheckState(boolValue(true) ? Qt::Checked : Qt::Unchecked);
    } else if(QTreeWidget* tree = qobject_cast<QTreeWidget*>(widget)) {
        QTreeWidgetItem* target = nullptr;
        if(params.contains("row")) {
            int row = intParam(params, "row", -1, -1, tree->topLevelItemCount() - 1);
            if(row >= 0 && row < tree->topLevelItemCount())
                target = tree->topLevelItem(row);
        } else {
            QString text = jsonScalarToString(value);
            std::function<QTreeWidgetItem*(QTreeWidgetItem*)> findItem = [&](QTreeWidgetItem* item) -> QTreeWidgetItem* {
                if(item->text(0).compare(text, Qt::CaseInsensitive) == 0)
                    return item;
                for(int i = 0; i < item->childCount(); ++i) {
                    if(QTreeWidgetItem* found = findItem(item->child(i)))
                        return found;
                }
                return nullptr;
            };
            for(int i = 0; i < tree->topLevelItemCount() && !target; ++i)
                target = findItem(tree->topLevelItem(i));
        }
        if(!target) {
            result.insert("error", QStringLiteral("Tree item not found"));
            return result;
        }
        tree->setCurrentItem(target);
        int column = intParam(params, "column", 0, 0, std::max(0, tree->columnCount() - 1));
        if(params.contains("checked") && target->flags().testFlag(Qt::ItemIsUserCheckable))
            target->setCheckState(column, boolValue(true) ? Qt::Checked : Qt::Unchecked);
        if(params.contains("itemText") && column >= 0)
            target->setText(column, params.value("itemText").toString());
    } else if(QTableWidget* table = qobject_cast<QTableWidget*>(widget)) {
        int row = intParam(params, "row", -1, -1, table->rowCount() - 1);
        int column = intParam(params, "column", 0, 0, std::max(0, table->columnCount() - 1));
        if(row < 0 || row >= table->rowCount()) {
            result.insert("error", QStringLiteral("Table row out of range"));
            return result;
        }
        QTableWidgetItem* item = table->item(row, column);
        if(params.contains("checked") && item && item->flags().testFlag(Qt::ItemIsUserCheckable))
            item->setCheckState(boolValue(true) ? Qt::Checked : Qt::Unchecked);
        if(params.contains("itemText") && item)
            item->setText(params.value("itemText").toString());
        QModelIndex index = table->model() ? table->model()->index(row, column) : QModelIndex();
        if(index.isValid())
            table->setCurrentIndex(index);
    } else if(QAbstractItemView* view = qobject_cast<QAbstractItemView*>(widget)) {
        QAbstractItemModel* model = view->model();
        if(!model) {
            result.insert("error", QStringLiteral("Item view has no model"));
            return result;
        }
        int row = intParam(params, "row", 0, 0, std::max(0, model->rowCount() - 1));
        int column = intParam(params, "column", 0, 0, std::max(0, model->columnCount() - 1));
        QModelIndex index = model->index(row, column);
        if(!index.isValid()) {
            result.insert("error", QStringLiteral("Item view index out of range"));
            return result;
        }
        view->setCurrentIndex(index);
    } else {
        result.insert("error", QStringLiteral("Widget type does not support setValue: ") + widgetTypeName(widget));
        return result;
    }

    QWidget* top = widget->window();
    QString topId = idFor(top, 'w');
    result.insert("widget", widgetToJson(widget, top, topId, QString()));
    return result;
}

QJsonObject AgentServer::widgetListItems(const QJsonObject& params)
{
    QString error;
    QWidget* widget = resolveWidget(params, error);
    QJsonObject result;
    if(!widget) {
        result.insert("error", error);
        return result;
    }
    int offset = intParam(params, "offset", 0, 0, 1000000);
    int limit = intParam(params, "limit", 100, 1, 500);
    result.insert("widgetId", idFor(widget, 'c'));
    result.insert("offset", offset);
    result.insert("limit", limit);

    if(QComboBox* combo = qobject_cast<QComboBox*>(widget)) {
        QJsonArray items;
        for(int i = offset; i < combo->count() && items.size() < limit; ++i)
            items.append(combo->itemText(i));
        result.insert("kind", "combobox");
        result.insert("total", combo->count());
        result.insert("items", items);
        return result;
    }
    if(QTabWidget* tabs = qobject_cast<QTabWidget*>(widget)) {
        QJsonArray items;
        for(int i = offset; i < tabs->count() && items.size() < limit; ++i)
            items.append(tabs->tabText(i));
        result.insert("kind", "tabs");
        result.insert("total", tabs->count());
        result.insert("items", items);
        return result;
    }
    if(QTabBar* bar = qobject_cast<QTabBar*>(widget)) {
        QJsonArray items;
        for(int i = offset; i < bar->count() && items.size() < limit; ++i)
            items.append(bar->tabText(i));
        result.insert("kind", "tabs");
        result.insert("total", bar->count());
        result.insert("items", items);
        return result;
    }
    if(QListWidget* list = qobject_cast<QListWidget*>(widget)) {
        QJsonArray rows;
        for(int i = offset; i < list->count() && rows.size() < limit; ++i) {
            QListWidgetItem* item = list->item(i);
            QJsonObject row;
            row.insert("index", i);
            row.insert("text", item->text());
            row.insert("selected", list->currentRow() == i);
            if(item->flags().testFlag(Qt::ItemIsUserCheckable))
                row.insert("checked", item->checkState() == Qt::Checked);
            rows.append(row);
        }
        result.insert("kind", "list");
        result.insert("total", list->count());
        result.insert("rows", rows);
        return result;
    }
    if(QTreeWidget* tree = qobject_cast<QTreeWidget*>(widget)) {
        QJsonArray columns;
        for(int c = 0; c < tree->columnCount() && c < 64; ++c)
            columns.append(tree->headerItem() ? tree->headerItem()->text(c) : QString());
        QJsonArray rows;
        int total = 0;
        std::function<void(QTreeWidgetItem*, int)> walk = [&](QTreeWidgetItem* item, int depth) {
            if(!item)
                return;
            if(total >= offset && rows.size() < limit) {
                QJsonObject row;
                row.insert("index", total);
                row.insert("depth", depth);
                row.insert("selected", tree->currentItem() == item);
                QJsonArray cells;
                for(int c = 0; c < tree->columnCount() && c < 64; ++c)
                    cells.append(item->text(c));
                row.insert("cells", cells);
                if(item->flags().testFlag(Qt::ItemIsUserCheckable))
                    row.insert("checked", item->checkState(0) == Qt::Checked);
                rows.append(row);
            }
            ++total;
            for(int i = 0; i < item->childCount(); ++i)
                walk(item->child(i), depth + 1);
        };
        for(int i = 0; i < tree->topLevelItemCount(); ++i)
            walk(tree->topLevelItem(i), 0);
        result.insert("kind", "tree");
        result.insert("total", total);
        result.insert("columns", columns);
        result.insert("rows", rows);
        return result;
    }
    if(QTableWidget* table = qobject_cast<QTableWidget*>(widget)) {
        QJsonArray columns;
        for(int c = 0; c < table->columnCount() && c < 64; ++c)
            columns.append(table->horizontalHeaderItem(c) ? table->horizontalHeaderItem(c)->text() : QString());
        QJsonArray rows;
        for(int r = offset; r < table->rowCount() && rows.size() < limit; ++r) {
            QJsonObject row;
            row.insert("index", r);
            QJsonArray cells;
            for(int c = 0; c < table->columnCount() && c < 64; ++c) {
                QTableWidgetItem* item = table->item(r, c);
                cells.append(item ? item->text() : QString());
            }
            row.insert("cells", cells);
            rows.append(row);
        }
        result.insert("kind", "table");
        result.insert("total", table->rowCount());
        result.insert("columns", columns);
        result.insert("rows", rows);
        return result;
    }
    if(QAbstractItemView* view = qobject_cast<QAbstractItemView*>(widget)) {
        QAbstractItemModel* model = view->model();
        if(!model) {
            result.insert("error", QStringLiteral("Item view has no model"));
            return result;
        }
        QJsonArray columns;
        int columnCount = std::min(model->columnCount(), 64);
        for(int c = 0; c < columnCount; ++c)
            columns.append(model->headerData(c, Qt::Horizontal, Qt::DisplayRole).toString());
        QJsonArray rows;
        int rowCount = model->rowCount();
        for(int r = offset; r < rowCount && rows.size() < limit; ++r) {
            QJsonArray cells;
            for(int c = 0; c < columnCount; ++c)
                cells.append(model->data(model->index(r, c), Qt::DisplayRole).toString());
            QJsonObject row;
            row.insert("index", r);
            row.insert("cells", cells);
            rows.append(row);
        }
        result.insert("kind", "itemview");
        result.insert("total", rowCount);
        result.insert("columns", columns);
        result.insert("rows", rows);
        return result;
    }
    result.insert("error", QStringLiteral("Widget does not expose items: ") + widgetTypeName(widget));
    return result;
}

QJsonObject AgentServer::pluginsList()
{
    QJsonObject result;
    const QString appDir = QCoreApplication::applicationDirPath();
    const QDir pluginDir(QDir(appDir).filePath(QStringLiteral("plugins")));
    QJsonArray files;
    if(pluginDir.exists()) {
        const QFileInfoList entries = pluginDir.entryInfoList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name | QDir::IgnoreCase);
        for(const QFileInfo& entry : entries) {
            QJsonObject file;
            file.insert("name", entry.fileName());
            file.insert("path", entry.absoluteFilePath());
            file.insert("suffix", entry.suffix().toLower());
            file.insert("size", (double)entry.size());
            file.insert("modified", entry.lastModified().toUTC().toString(Qt::ISODate));
            bool isPlugin = entry.suffix().compare("dp64", Qt::CaseInsensitive) == 0 ||
                            entry.suffix().compare("dp32", Qt::CaseInsensitive) == 0;
            if(isPlugin) {
                const QString pathNative = QDir::toNativeSeparators(entry.absoluteFilePath());
                HMODULE module = nullptr;
#ifdef Q_OS_WIN
                module = GetModuleHandleW(reinterpret_cast<const wchar_t*>(pathNative.utf16()));
#endif
                file.insert("loaded", module != nullptr);
                if(entry.size() <= 64 * 1024 * 1024) {
                    QFile handle(entry.absoluteFilePath());
                    if(handle.open(QIODevice::ReadOnly)) {
                        QCryptographicHash hash(QCryptographicHash::Sha256);
                        if(hash.addData(&handle))
                            file.insert("sha256", QString::fromLatin1(hash.result().toHex()));
                    }
                }
            }
            files.append(file);
        }
    }

    // Expose every action for plugin-created top-level menus and the Plugins
    // menu, without picking up unrelated context menus.
    QHash<QAction*, ActionRecord> records = collectActions();
    QStringList pluginRoots;
    for(QWidget* widget : QApplication::topLevelWidgets()) {
        if(!widget)
            continue;
        for(QMenuBar* menuBar : widget->findChildren<QMenuBar*>()) {
            for(QAction* action : menuBar->actions()) {
                QMenu* menu = action ? action->menu() : nullptr;
                if(!menu)
                    continue;
                const QString title = cleanText(action->text()).toLower();
                if(menu->objectName() == QStringLiteral("menuPlugins") ||
                   (menu->objectName().isEmpty() && !title.isEmpty())) {
                    if(!pluginRoots.contains(title))
                        pluginRoots.append(title);
                }
            }
        }
    }
    QJsonArray menus;
    QJsonArray menuActions;
    for(auto it = records.constBegin(); it != records.constEnd(); ++it) {
        QAction* action = it.key();
        const ActionRecord& record = it.value();
        if(!action || record.isMenu)
            continue;
        bool isPluginAction = false;
        for(const auto& fullPath : record.fullPaths) {
            QStringList parts = fullPath.split(QStringLiteral(" > "));
            if(parts.size() >= 2 && pluginRoots.contains(cleanText(parts.first()).toLower()))
                isPluginAction = true;
        }
        if(!isPluginAction)
            continue;
        if(!menus.contains(record.menuPaths.isEmpty() ? QString() : record.menuPaths.first()))
            menus.append(record.menuPaths.isEmpty() ? QString() : record.menuPaths.first());
        QJsonObject entry;
        entry.insert("id", idFor(action, 'a'));
        entry.insert("text", cleanText(action->text()));
        entry.insert("objectName", action->objectName());
        entry.insert("menuPath", record.menuPaths.isEmpty() ? QString() : record.menuPaths.first());
        entry.insert("fullPath", record.fullPaths.isEmpty() ? cleanText(action->text()) : record.fullPaths.first());
        entry.insert("enabled", action->isEnabled());
        entry.insert("visible", action->isVisible());
        entry.insert("checkable", action->isCheckable());
        entry.insert("checked", action->isChecked());
        menuActions.append(entry);
    }

    result.insert("applicationDirPath", appDir);
    result.insert("pluginDirectory", pluginDir.absolutePath());
    result.insert("files", files);
    result.insert("pluginMenus", menus);
    result.insert("menuActions", menuActions);
    return result;
}

QJsonObject AgentServer::appExit()
{
    QJsonObject result;
    result.insert("queued", true);
    QTimer::singleShot(0, qApp, []() {
        QCoreApplication::quit();
    });
    return result;
}

static void startAgentServerRoutine()
{
    QTimer::singleShot(0, qApp, []() {
        AgentServer::instance().start();
    });
}

Q_COREAPP_STARTUP_FUNCTION(startAgentServerRoutine)
